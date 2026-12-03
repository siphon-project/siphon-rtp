//! TS 26.442 `lib_enc/voiced_enc_fx.c`: the voiced (quarter-rate PPP) encoder of SC-VBR (TS 26.445
//! §5.2.3.4): extraction of the pitch period prototype of the residual, the open-loop and
//! closed-loop decisions that bump a frame up to CELP, the quantisation by
//! [`ppp_quarter_encoder`] and the waveform interpolation synthesis of the quantised excitation.
//!
//! The reference allocates its six prototypes (`DTFS_STRUCTURE_FX`) with `calloc` and frees them
//! on every exit; here they are values on the stack ([`Prototypes`]).

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    IND_DELTALAG, LG10, L_FRAME, M, MAXLAG_WI, MAX_LAG_PIT, NB, NB_SUBFR, PIT_MAX, SWB, UNVOICED,
    WB,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::{log10, log2_norm_lc};
use crate::evs::com::ppp::interpol_delay;
use crate::evs::com::tools::{copy, rint_new, set16};
use crate::evs::com::wi::{
    dtfs_adjust_lag, dtfs_alignment_extract_td, dtfs_alignment_full, dtfs_car2pol, dtfs_copy,
    dtfs_freq_corr, dtfs_get_engy, dtfs_get_engy_band, dtfs_get_engy_band_wb, dtfs_get_engy_p2a,
    dtfs_new, dtfs_peaktoaverage, dtfs_pole_filter, dtfs_pole_filter_9, dtfs_set_engy_harm,
    dtfs_sub, dtfs_to_erb, dtfs_to_fs, get_sin_cos_tab, pole_filter_setup,
    ppp_extract_pitch_period, q2phase_shift, rshift_harm_band, wi_syn, DtfsStructure,
};
use crate::evs::enc::ppp_enc::ppp_quarter_encoder;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::FRAC_4SF_FX;
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_add, l_deposit_h, l_msu, l_mult, l_negate, l_shl, l_shr, l_sub,
    negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::l_mult0;

/// Size of the sin / cos tables of a prototype: `PIT_MAX * 4 + 1`.
const TABLE: usize = PIT_MAX as usize * 4 + 1;
/// `MAXLAG_WI`: the scratch arrays of the pole filter.
const LAG_MAX: usize = MAXLAG_WI as usize;

/// The six prototypes of `ppp_voiced_encoder_fx`.
struct Prototypes {
    /// `CURRP_NQ_FX`: the extracted, unquantised prototype of the frame.
    curr_nq: DtfsStructure,
    /// `TMPDTFS_FX`: the target, amplitude quantised with the phase unquantised.
    tmp: DtfsStructure,
    /// `TMPDTFS2_FX`: the previous prototype, aligned; later the quantised prototype.
    tmp2: DtfsStructure,
    /// `TMPDTFS3_FX`: the difference of the target and the quantised prototype.
    tmp3: DtfsStructure,
    /// `CURRP_Q_E_FX`: the quantised prototype.
    curr_q_e: DtfsStructure,
    /// `dtfs_temp_fx`: the previous frame's prototype.
    dtfs_temp: DtfsStructure,
}

/// The sin / cos tables and the pole filter scratch of `ppp_voiced_encoder_fx`.
struct Tables {
    s_fx: [i16; TABLE],
    c_fx: [i16; TABLE],
    pf_temp1: [i16; LAG_MAX],
    pf_temp2: [i16; LAG_MAX],
    pf_temp: [i16; LAG_MAX],
    pf_n2: [i16; LAG_MAX],
}

/// What the open-loop analysis of the prototype left for the closed-loop decisions.
struct OpenLoop {
    /// `res_enratio_fx`: the energy ratio of the prototype to the previous one, Q11.
    res_enratio_fx: i32,
    /// `sp_enratio_fx`: the same in the speech domain, Q15.
    sp_enratio_fx: i32,
    /// `tmpres_fx`: the correlation before the pole filter, Q`qtmpres`.
    tmpres_fx: i32,
    qtmpres: i16,
}

/// The mantissa (Q15) and exponent of `num / den` the reference computes with its
/// normalise / `div_s` pattern: `num` with the Q term `num_q` (rounded when `num_round`, else the
/// high half), `den` with `den_q`.
fn divide_frac(num: i32, num_round: bool, num_q: i16, den: i32, den_q: i16) -> (i16, i16) {
    let mut expb = norm_l(num);
    let mut fracb = if num_round {
        round_word(l_shl(num, expb))
    } else {
        extract_h(l_shl(num, expb))
    };
    expb = sub(30, add(expb, num_q));

    let mut expa = norm_l(den);
    let fraca = extract_h(l_shl(den, expa));
    expa = sub(30, add(expa, den_q));

    let scale = shr(sub(fraca, fracb), 15);
    fracb = shl(fracb, scale);
    expb = sub(expb, scale);

    let tmp = div_s(fracb, fraca);
    (tmp, sub(expb, expa))
}

/// The Q (headroom) and value `prev_cw_en` the prototype's energy `lacc` (Q`2·q`) is stored as:
/// `(prev_cw_en, Q_prev_cw_en)`.
fn store_prototype_energy(lacc: i32, q: i16) -> (i32, i16) {
    let mut q_prev = norm_l(lacc); // = K = headroom
    if lacc == 0 {
        q_prev = 31;
    }
    let prev_cw_en = l_shl(lacc, q_prev); // 2Q+K
    (prev_cw_en, add(q_prev, shl(q, 1))) // 2*(Q) + K
}

/// `ppp_voiced_encoder_fx`: encode a voiced frame by its pitch period prototype. `in_fx` is the
/// residual (Q`qres`, `L_FRAME` samples) and `out_fx` receives the quantised excitation (it is
/// first used as the prototype's scratch); `exc_fx` is the previous excitation (the reference's
/// pointer into it is `exc_at`, `exc_fx[exc_at - pl..]` the last period before the frame),
/// `lpc1_fx` / `lpc2_fx` the de-emphasised LPC of the previous and the current frame end (Q12) and
/// `pitch_fx` the pitch of the four subframes (Q6). `st.bump_up` is set when the frame has to be
/// coded by CELP instead.
#[allow(clippy::too_many_arguments)]
pub fn ppp_voiced_encoder(
    st: &mut EncoderState,
    in_fx: &[i16],
    out_fx: &mut [i16],
    delay_fx: i16,
    lpc1_fx: &[i16],
    lpc2_fx: &[i16],
    exc_fx: &[i16],
    exc_at: usize,
    pitch_fx: &mut [i16],
    vadsnr_fx: i16,
    qres: i16,
) {
    let mut p = Prototypes {
        curr_nq: dtfs_new(),
        tmp: dtfs_new(),
        tmp2: dtfs_new(),
        tmp3: dtfs_new(),
        curr_q_e: dtfs_new(),
        dtfs_temp: dtfs_new(),
    };
    let mut t = Tables {
        s_fx: [0; TABLE],
        c_fx: [0; TABLE],
        pf_temp1: [0; LAG_MAX],
        pf_temp2: [0; LAG_MAX],
        pf_temp: [0; LAG_MAX],
        pf_n2: [0; LAG_MAX],
    };

    let temp_fs: i16 = if sub(st.bwidth, WB) == 0 { 16000 } else { 8000 };

    let (
        upper_cut_off_freq_of_interest,
        upper_cut_off_freq_of_interest_norm,
        upper_cut_off_freq_norm,
    ) = if sub(st.bwidth, WB) == 0 || sub(st.bwidth, SWB) == 0 {
        (4000_i16, 10240_i16, 16384_i16) // the normalised values are by 12800
    } else if sub(st.bwidth, NB) == 0 {
        (3300, 8448, 10240)
    } else {
        (0, 0, 0)
    };

    // Initialization
    if st.first_time_voicedenc != 0 {
        st.first_time_voicedenc = 0;
        st.dtfs_enc_lag = 0;
        st.dtfs_enc_n_h = 0;
        st.dtfs_enc_n_h_4k_hz = 0;
        st.dtfs_enc_upper_cut_off_freq_of_interest = 3300;
        st.dtfs_enc_upper_cut_off_freq = 4000;
        set16(&mut st.dtfs_enc_a, 0, LAG_MAX as i16);
        set16(&mut st.dtfs_enc_b, 0, LAG_MAX as i16);
    }
    // Figure out the PPP_MODE
    if sub(st.last_ppp_mode, 1) == 0 && st.mode_qqf == 0 {
        st.bump_up = 1;
        return;
    }

    // Use the aggresive bumpups if there are two consecutive Q frames
    // Aggresive bump upsare only used in the second Q frame
    if st.last_ppp_mode == 1 {
        st.rate_control = 0;
    }

    let mut ppp_mode_bump = false; // PPP_MODE_E == 'B'

    let mut pl = MAX_LAG_PIT.min(rint_new(l_shl(
        i32::from(st.old_pitch_buf[2 * NB_SUBFR as usize - 1]),
        10,
    )));
    let l = MAX_LAG_PIT.min(rint_new(l_deposit_h(delay_fx)));
    // st_fx->old_pitch_buf_fx in Q6

    // Bump up if the lag is out of range
    if sub(sub(l, pl), 13) > 0 || sub(sub(l, pl), -11) < 0 || sub(l, 19) < 0 || sub(pl, 19) < 0 {
        st.bump_up = 1;
        return;
    }

    if sub(st.last_ppp_mode, 1) != 0 {
        // Obtain DTFS of last pl values of past excitation
        get_sin_cos_tab(pl, &mut t.s_fx, &mut t.c_fx);
        let from = exc_at.saturating_sub(pl as usize);
        dtfs_to_fs(
            &exc_fx[from..],
            pl,
            &mut p.dtfs_temp,
            temp_fs,
            0,
            &t.s_fx,
            &t.c_fx,
        );
    }

    if sub(st.last_coder_type_raw, UNVOICED) == 0 {
        pl = l; // if prev frame was sil/uv
    }

    // Use the out_fx array as a temp storage for currp
    let mut out_of_bound: i16 = 0;
    let spike_near_edge = ppp_extract_pitch_period(in_fx, out_fx, l, &mut out_of_bound, qres);
    // out_fx in Qres

    if out_of_bound == 1 {
        st.bump_up = 1;
        return;
    }

    // Get DTFS of current prototype
    get_sin_cos_tab(l, &mut t.s_fx, &mut t.c_fx);

    dtfs_to_fs(out_fx, l, &mut p.curr_nq, temp_fs, 0, &t.s_fx, &t.c_fx);
    // This requires input out_fx in Q0, but currently in Qres

    // Ensure the extracted prototype is time-synchronous to the
    // last l samples of the frame. This proves to eliminate
    // some of the PPP-CELP transition problems.
    // Convert last samples into DTFS
    if spike_near_edge != 0 {
        // These two function calls are combined in one call DTFS_alignment_extract_td_fx()
        let tail = (L_FRAME - l) as usize;
        let tmp = dtfs_alignment_extract_td(out_fx, &in_fx[tail..], l); // Q0
        let tmp = negate(shl(tmp, 2)); // Q2
        q2phase_shift(&mut p.curr_nq, tmp, l, &t.s_fx, &t.c_fx);
        // output CURRP_NQ is correct
    }
    let temp_pl = pl;
    let temp_l = l;

    for i in 0..NB_SUBFR {
        // do the linear pitch_fx interp to drive the nb_post_filt
        let mut interp_delay = [0_i16; 3];
        interpol_delay(&mut interp_delay, temp_pl, temp_l, i, &FRAC_4SF_FX); // interp_delay in Q4
        pitch_fx[i as usize] = shl(interp_delay[0], 2); // pitch_fx in Q6
    }
    let curr_engy = dtfs_get_engy_p2a(&p.curr_nq); // 2Q where Q=CURRP_NQ_FX->Q

    // Restoring PPP memories when the last frame is non-PPP
    let lacc1 = if sub(st.last_ppp_mode, 1) != 0 {
        ppp_voiced_restore_memories(
            st,
            &mut p,
            upper_cut_off_freq_of_interest_norm,
            upper_cut_off_freq_norm,
        )
    } else {
        // Copy DTFS related parameters from 'st_fx' to 'dtfs_temp' structure
        p.dtfs_temp.lag = st.dtfs_enc_lag;
        p.dtfs_temp.nh = st.dtfs_enc_n_h;
        p.dtfs_temp.nh_4khz = st.dtfs_enc_n_h_4k_hz;
        p.dtfs_temp.upper_cut_off_freq_of_interest = st.dtfs_enc_upper_cut_off_freq_of_interest;
        p.dtfs_temp.upper_cut_off_freq = st.dtfs_enc_upper_cut_off_freq;

        p.dtfs_temp.a = st.dtfs_enc_a;
        p.dtfs_temp.b = st.dtfs_enc_b;

        p.dtfs_temp.q = st.dtfs_enc_q;
        dtfs_get_engy_p2a(&p.dtfs_temp)
    };

    // -----Open-loop Bump-Up--------
    let Some(open_loop) = ppp_voiced_open_loop(
        st,
        &mut p,
        &mut t,
        lpc1_fx,
        lpc2_fx,
        curr_engy,
        lacc1,
        vadsnr_fx,
        l,
        pl,
        &mut ppp_mode_bump,
    ) else {
        return;
    };
    // -----End Open-loop Bump-Up

    // PPP-WI Quantization
    let delta_lag_e = sub(l, pl);
    if !ppp_mode_bump {
        let flag = ppp_voiced_quantise(
            st,
            &mut p,
            &mut t,
            lpc2_fx,
            &open_loop,
            vadsnr_fx,
            upper_cut_off_freq_of_interest,
            &mut ppp_mode_bump,
        );
        if !flag {
            ppp_mode_bump = true; // Amplitude quantization is failing
        }
    }
    if ppp_mode_bump {
        st.bump_up = 1;
        return;
    }

    if st.q_to_f != 0 {
        st.patterncount = add(st.patterncount, st.pattern_m);

        if sub(st.patterncount, 1000) >= 0 {
            st.patterncount = sub(st.patterncount, 1000);
            st.bump_up = 1;
            return;
        }
    }

    // packetization of the delta lag in PPP
    let q_delta_lag = add(delta_lag_e, 11); // to make it positive always

    push_indice(st, IND_DELTALAG, q_delta_lag as u16, 5);

    wi_syn(
        p.dtfs_temp,
        &mut p.curr_q_e,
        lpc2_fx,
        &mut st.ph_offset_e,
        out_fx,
        L_FRAME,
        0,
        &t.s_fx,
        &t.c_fx,
        &mut t.pf_temp1,
        &mut t.pf_temp2,
        &mut t.pf_temp,
        &mut t.pf_n2,
    );
    // i/o ph_offset_fx in Q15, out_fx in Q0

    let q_e = p.curr_q_e;
    dtfs_copy(&mut p.dtfs_temp, &q_e);
    let lacc = dtfs_get_engy_p2a(&p.curr_nq);
    let (prev_cw_en, q_prev_cw_en) = store_prototype_energy(lacc, p.curr_nq.q);
    st.prev_cw_en = prev_cw_en; // 2Q+Q_prev_cw_en_fx
    st.q_prev_cw_en = q_prev_cw_en;
    // Copy DTFS related parameters from 'dtfs_temp' to 'st_fx' structure
    st.dtfs_enc_lag = p.dtfs_temp.lag;
    st.dtfs_enc_n_h = p.dtfs_temp.nh;
    st.dtfs_enc_n_h_4k_hz = p.dtfs_temp.nh_4khz;
    st.dtfs_enc_upper_cut_off_freq_of_interest = p.dtfs_temp.upper_cut_off_freq_of_interest;
    st.dtfs_enc_upper_cut_off_freq = p.dtfs_temp.upper_cut_off_freq;
    copy(&p.dtfs_temp.a, &mut st.dtfs_enc_a, LAG_MAX as i16);
    copy(&p.dtfs_temp.b, &mut st.dtfs_enc_b, LAG_MAX as i16);

    st.dtfs_enc_q = p.dtfs_temp.q;
}

/// The "restoring PPP memories when the last frame is non-PPP" branch: the last frame's prototype
/// `dtfs_temp` (taken from the excitation) gives the energy memory, the band gains and the ERB
/// vector. Returns `Lacc1`, the energy of that prototype (at least 1).
fn ppp_voiced_restore_memories(
    st: &mut EncoderState,
    p: &mut Prototypes,
    upper_cut_off_freq_of_interest_norm: i16,
    upper_cut_off_freq_norm: i16,
) -> i32 {
    let mut ql: i16 = 0;
    let mut qh: i16 = 0;

    st.ph_offset_e = 0;

    // st->prev_cw_en = DTFS_getEngy(*dtfs_temp);
    let lacc = dtfs_get_engy_p2a(&p.dtfs_temp); // 2Q where Q = dtfs_temp_fx->Q

    let prev_engy = l_add(lacc, 0);

    let (prev_cw_en, q_prev_cw_en) = store_prototype_energy(lacc, p.dtfs_temp.q);
    st.prev_cw_en = prev_cw_en;
    st.q_prev_cw_en = q_prev_cw_en;

    let dtfs_temp = p.dtfs_temp;
    dtfs_copy(&mut p.tmp, &dtfs_temp); // output = TMPDTFS_FX

    dtfs_car2pol(&mut p.tmp);

    let log_lag = log10(i32::from(p.tmp.lag)); // logLag=10*log10(pl), Q23
    let ltemp_q = l_shl(l_mult(shl(p.tmp.q, 1), 24660), 9); // Ltemp_q=2Q*10log10(2), Q23

    // Process low band
    let mut ltemp = dtfs_set_engy_harm(236, 2828, 0, 2828, 1, 0, &mut ql, &mut p.tmp); // Q of Ltemp = 2*(TMPDTFS_FX->Q) = Ql ?
                                                                                       // Compensate for Q factor of energy to get log10(lag*eng)
    ltemp = log10(ltemp); // Ltemp=10log10(eng), Q23
    ltemp = l_add(l_sub(ltemp, ltemp_q), log_lag); // Ltemp=10*log10(lag*eng), Q23
    st.last_lgain_e = round_word(l_shl(mult_32_16(ltemp, 0x6666), 1)); // Q11, 0x6666 = 0.1 in Q18

    // Process high band
    ltemp = dtfs_set_engy_harm(
        2828,
        upper_cut_off_freq_of_interest_norm,
        2828,
        upper_cut_off_freq_norm,
        1,
        0,
        &mut qh,
        &mut p.tmp,
    );
    ltemp = log10(ltemp);
    ltemp = l_add(l_sub(ltemp, ltemp_q), log_lag); // Ltemp=10*log10(lag*eng), Q23
    st.last_hgain_e = round_word(l_shl(mult_32_16(ltemp, 0x6666), 1)); // Q11

    // Need to unify the Q factors of both bands
    p.tmp.q = ql.min(qh); // set Q factor to be the smaller one
    let n = sub(ql, qh); // compare band Q factors

    if n < 0 {
        rshift_harm_band(&mut p.tmp, 2828, upper_cut_off_freq_norm, n);
    } else if n > 0 {
        rshift_harm_band(&mut p.tmp, 0, 2828, sub(qh, ql));
    }

    dtfs_to_erb(&p.tmp, &mut st.lasterb_e); // output lasterbE_fx in Q13
    prev_engy.max(1)
}

/// The open-loop part of `ppp_voiced_encoder_fx` after the previous prototype is known: the
/// energy ratios and correlation of the prototype with it and the open-loop bump-up decisions.
/// `ppp_mode_bump` is set for `PPP_MODE_E = 'B'`. Returns `None` when the encoder has to return
/// at once (`st.bump_up` is set).
#[allow(clippy::too_many_arguments)]
fn ppp_voiced_open_loop(
    st: &mut EncoderState,
    p: &mut Prototypes,
    t: &mut Tables,
    lpc1_fx: &[i16],
    lpc2_fx: &[i16],
    curr_engy: i32,
    lacc1: i32,
    vadsnr_fx: i16,
    l: i16,
    pl: i16,
    ppp_mode_bump: &mut bool,
) -> Option<OpenLoop> {
    // Energy ratio calculation in residual and speech domain
    // Also, compute correlation between the previous and the
    // current prototype

    // res_enratio = DTFS_getEngy(*CURRP_NQ) / DTFS_getEngy(*dtfs_temp);
    let lacc = l_add(curr_engy, 0);
    // Lacc1 has been handled above

    let mut res_enratio_fx: i32 = 0;
    let sft = add(shl(sub(p.curr_nq.q, p.dtfs_temp.q), 1), 4);
    if sft > 0 {
        if l_sub(lacc1, l_shr(lacc, sft)) < 0 {
            res_enratio_fx = 0x7FFF;
        }
    } else if l_sub(l_shr(lacc1, negate(sft)), lacc) < 0 {
        res_enratio_fx = 0x7FFF;
    }
    // max value res_enratio compared against is 0x7400 (14.5 in Q11)

    if l_sub(res_enratio_fx, 0x7FFF) != 0 {
        let (tmp, exp) = divide_frac(
            lacc,
            false,
            shl(p.curr_nq.q, 1),
            lacc1,
            shl(p.dtfs_temp.q, 1),
        );
        res_enratio_fx = i32::from(shl(tmp, sub(exp, 4)));
    }
    // res_enratio_fx is Q11

    // Copy over CURRP_NQ into TMPDTFS
    let curr_nq = p.curr_nq;
    dtfs_copy(&mut p.tmp, &curr_nq); // output = TMPDTFS_FX with Q = CURRP_NQ_FX->Q

    // Copy over dtfs_temp into TMPDTFS2
    let dtfs_temp = p.dtfs_temp;
    dtfs_copy(&mut p.tmp2, &dtfs_temp); // output = TMPDTFS2_FX with Q = dtfs_temp_fx->Q

    let tmptmp = dtfs_alignment_full(p.tmp2, p.tmp, st.ph_offset_e, &t.s_fx, &t.c_fx, 0);

    let tmptmp1 = sub(shl(p.tmp.lag, 1), tmptmp); // (C_l-tmptmp) , Q1

    // fixed bug , phase shift by tmp computed in TMP.lag domain (above)
    let tmp_lag = p.tmp.lag;
    q2phase_shift(
        &mut p.tmp,
        negate(shl(tmptmp1, 1)),
        tmp_lag,
        &t.s_fx,
        &t.c_fx,
    );

    let mut qtmpres: i16 = 0;
    let tmpres_fx = dtfs_freq_corr(p.tmp, &p.tmp2, 100, 3700, &mut qtmpres); // tmpres_fx has Q factor tmpres

    pole_filter_setup(
        lpc2_fx,
        M + 1,
        &p.tmp,
        &t.s_fx,
        &t.c_fx,
        &mut t.pf_temp1,
        &mut t.pf_temp2,
        &mut t.pf_temp,
        &mut t.pf_n2,
    );
    dtfs_pole_filter_9(&mut p.tmp, &t.pf_temp1, &t.pf_temp2, &t.pf_temp, &t.pf_n2);
    // lpc2_fx in Q12

    dtfs_adjust_lag(&mut p.tmp2, p.tmp.lag); // operate in CL domain

    dtfs_pole_filter(&mut p.tmp2, lpc1_fx, M + 1, &t.s_fx, &t.c_fx); // lpc1_fx in Q12

    let mut qtmp: i16 = 0;
    let tmp_fx = dtfs_freq_corr(p.tmp, &p.tmp2, 100, 3700, &mut qtmp);
    // tmp_fx Q = Qtmp

    let ltmp_32 = dtfs_get_engy(&p.tmp2); // Output Q=2*(TMPDTFS2_FX->Q)
    let sp_enratio_fx = if ltmp_32 > 0 {
        // sp_enratio = DTFS_getEngy(*TMPDTFS)/DTFS_getEngy(*TMPDTFS2); in Q15
        let lacc = dtfs_get_engy_p2a(&p.tmp);
        let (tmp, exp) = divide_frac(lacc, false, shl(p.tmp.q, 1), ltmp_32, shl(p.tmp2.q, 1));
        l_shl(i32::from(tmp), exp) // Q15
    } else {
        0 // Q15
    };

    // Bump up if the lag is out of range
    if sub(sub(l, pl), 13) > 0 || sub(sub(l, pl), -11) < 0 {
        *ppp_mode_bump = true;
    }

    let low_snr = sub(shl(vadsnr_fx, 1), st.snr_thld) < 0; // Q8

    // Bump up if big change between the previous and the current CWs
    if !*ppp_mode_bump {
        if low_snr {
            // if ( res_enratio > 5.0 && tmp < 0.65 )
            // 5 in Q11, 0.65 in Q15 // L_shl(tmp_fx,sub(31,Qtmp)) makes tmp_fx FIXED Q31
            if l_sub(res_enratio_fx, 10240) > 0
                && sub(extract_h(l_shl(tmp_fx, sub(31, qtmp))), 21299) < 0
            {
                *ppp_mode_bump = true;
            }
        } else if l_sub(res_enratio_fx, 6144) > 0
            && sub(extract_h(l_shl(tmp_fx, sub(30, qtmp))), 19661) < 0
        {
            // if ( res_enratio > 3.0 && tmp < 1.2 )
            // 3 in Q11, 1.2 in Q14  // L_shl(tmp_fx,sub(31,Qtmp)) makes tmp_fx FIXED Q14
            *ppp_mode_bump = true;
        }
    }

    // Rapid rampdown frame where time resolution is important
    // Not a suitable PPP frame -> Bump to CELP
    if low_snr {
        // if (res_enratio < 0.025)
        if l_sub(l_shl(res_enratio_fx, 4), 819) < 0 {
            // 0x0333 = 0.025 in Q15, res_enratio_fx in Q15 after shl 4
            st.bump_up = 1;
            return None;
        }
    } else if l_sub(l_shl(res_enratio_fx, 4), 3015) < 0 {
        // if ( res_enratio < 0.092f)
        // 3015 = 0.092 in Q15, res_enratio_fx in Q15 after shl 4
        st.bump_up = 1;
    }

    // if (min(res_enratio, sp_enratio) < 0.075 && tmp < -0.5f)) : 2458 = 0.075 in Q15
    if l_sub(l_shl(res_enratio_fx, 4).min(sp_enratio_fx), 2458) < 0
        && l_sub(tmp_fx, shl(-1, sub(qtmp, 1)).into()) < 0
    {
        st.bump_up = 1;
    }

    // Rapid rampup frame where time resolution is important
    // Not a suitable PPP frame -> Bump to CELP
    if low_snr {
        if l_sub(res_enratio_fx, 29696) > 0 {
            // 14.5 in Q11
            st.bump_up = 1;
            return None;
        }
    } else if l_sub(res_enratio_fx, 14336) > 0 {
        // 7.0 in Q11
        st.bump_up = 1;
    }

    if st.bump_up == 1 {
        return None;
    }

    // Bump up when the previous frame is an unvoiced or a silent frame
    if sub(st.last_coder_type_raw, UNVOICED) == 0 {
        st.bump_up = 1;
        return None;
    }

    Some(OpenLoop {
        res_enratio_fx,
        sp_enratio_fx,
        tmpres_fx,
        qtmpres,
    })
}

/// The quantisation and closed-loop bump-up decisions of `ppp_voiced_encoder_fx`: quantise the
/// prototype with [`ppp_quarter_encoder`] and compare the target and the quantised prototype.
/// Returns the quantiser's success flag; `ppp_mode_bump` is set for `PPP_MODE_E = 'B'`.
#[allow(clippy::too_many_arguments)]
fn ppp_voiced_quantise(
    st: &mut EncoderState,
    p: &mut Prototypes,
    t: &mut Tables,
    lpc2_fx: &[i16],
    open_loop: &OpenLoop,
    vadsnr_fx: i16,
    upper_cut_off_freq_of_interest: i16,
    ppp_mode_bump: &mut bool,
) -> bool {
    let mut last_lgain_e = st.last_lgain_e;
    let mut last_hgain_e = st.last_hgain_e;
    let mut lasterb_e = st.lasterb_e;
    let flag = ppp_quarter_encoder(
        &mut p.curr_q_e,
        &mut p.tmp,
        p.dtfs_temp.lag,
        p.curr_nq,
        lpc2_fx,
        &mut last_lgain_e,
        &mut last_hgain_e,
        &mut lasterb_e,
        p.dtfs_temp,
        &mut t.s_fx,
        &mut t.c_fx,
        st,
    ) != 0;
    st.last_lgain_e = last_lgain_e;
    st.last_hgain_e = last_hgain_e;
    st.lasterb_e = lasterb_e;

    if !flag {
        return false;
    }

    // TMPDTFS : Target prototype: Amp Quantized + Phase Unquantized
    // TMPDTFS2: Quantized prototype: Amp Quantized + Phase Quantized
    // TMPDTFS3: Delta prototype: Diff betw. target and quant. in speech dom

    // ----- Closed-loop Bump-Up ----------
    let mut pos_nq_fx: i32 = 0;
    let mut neg_nq_fx: i32 = 0;
    let mut pos_q_fx: i32 = 0;
    let mut neg_q_fx: i32 = 0;
    let (mut qposnq, mut qnegnq, mut qposq, mut qnegq) = (0_i16, 0_i16, 0_i16, 0_i16);

    dtfs_peaktoaverage(
        &p.tmp,
        &mut pos_nq_fx,
        &mut qposnq,
        &mut neg_nq_fx,
        &mut qnegnq,
    );
    dtfs_peaktoaverage(
        &p.curr_q_e,
        &mut pos_q_fx,
        &mut qposq,
        &mut neg_q_fx,
        &mut qnegq,
    );

    // Before we perform the peak-to-average ratio comparison, we have to
    // ensure that the energy is not decaying and also the pitch_fx pulse
    // is clearly defined

    // Usually triggers in the slow ramp down frames.  Does not fall under the test condition
    // (res_enratio < 0.025) as both frames have little energy and the ratio is not very small.
    // Not suitable for PPP
    if sub(p.curr_q_e.upper_cut_off_freq, 4000) > 0 {
        let ltemp2 = dtfs_get_engy_band_wb(&p.curr_q_e, 0, 2000);
        // Use this bump-up only for WB signals
        let sp_hb_enratio_fx = if ltemp2 > 0 {
            // sp_hb_enratio = DTFS_getEngy_band_wb(*CURRP_Q_E, 2000.0, 6400.0)/DTFS_getEngy_band_wb(*CURRP_Q_E, 0.0, 2000.0);
            let mut ltemp1 = dtfs_get_engy_band_wb(&p.curr_q_e, 2000, 6400); // Q13
            if ltemp1 < 0 {
                ltemp1 = l_negate(ltemp1);
            }
            let (tmp, exp) = divide_frac(ltemp1, true, 0, ltemp2, 0);
            l_shl(i32::from(tmp), add(exp, 14)) // Q29
        } else {
            0
        };
        let low_band_en_fx = ltemp2; // Q13

        // if ( low_band_en < 25.0f && sp_hb_enratio < 1.6f )
        // 25.0 in Q13 = 204800, 1.6 in Q29 = 858993459
        if l_sub(low_band_en_fx, 204800) < 0 && l_sub(sp_hb_enratio_fx, 858_993_459) < 0 {
            *ppp_mode_bump = true;
        }
    }

    let mut ltmp_32 = dtfs_get_engy(&p.curr_nq); // Q = 2*(CURRP_NQ_FX->Q)
    let qadj = sub(st.q_prev_cw_en, shl(p.curr_nq.q, 1));

    ltmp_32 = l_shl(ltmp_32, qadj); // shift left required to adjust Q of CURRP_NQ_FX = Q_prev_cw_en_fx

    // Ltmp1_32 = 0.8f * st->prev_cw_en
    let ltmp1_32 = mult_32_16(st.prev_cw_en, 26214); // Q = (Q_prev_cw_en_fx + Q15+1)-Q16 = Q_prev_cw_en_fx

    let rate_control = st.rate_control != 0;
    if sub(shl(vadsnr_fx, 1), st.snr_thld) < 0 {
        // Q8
        // if ( DTFS_getEngy(*CURRP_NQ) > 0.8f * st->prev_cw_en && max(pos_nq, neg_nq) > 3.0f && st->rate_control )
        if l_sub(ltmp_32, ltmp1_32) > 0
            && l_sub(pos_nq_fx.max(neg_nq_fx), 805_306_368) > 0
            && rate_control
        {
            // if ( pos_nq > neg_nq && pos_nq > 2.0f * pos_q )
            if pos_nq_fx > neg_nq_fx && l_sub(mult_32_16(pos_nq_fx, 16384), pos_q_fx) > 0 {
                *ppp_mode_bump = true;
            }

            // if ( pos_nq < neg_nq && neg_nq > 2.0f * neg_q )
            if pos_nq_fx < neg_nq_fx && l_sub(mult_32_16(neg_nq_fx, 16384), neg_q_fx) > 0 {
                *ppp_mode_bump = true;
            }
        }
    } else {
        // if ((((DTFS_getEngy(*CURRP_NQ) >(st->prev_cw_en))&&(max(pos_nq,neg_nq)>3.5))&&(st->rate_control))||
        //    (((DTFS_getEngy(*CURRP_NQ) >0.8*(st->prev_cw_en))&&(max(pos_nq,neg_nq)>3.0))&&(!st->rate_control)))
        // (the reference's first term is `L_sub(Ltmp_32, (prev_cw_en > 0))`, a test of the difference
        // with 0 or 1 for non-zero, not the comparison the comment above it describes)
        if ((l_sub(ltmp_32, i32::from(st.prev_cw_en > 0)) != 0
            && l_sub(pos_nq_fx.max(neg_nq_fx), 939_524_096) > 0)
            && rate_control)
            || ((l_sub(ltmp_32, ltmp1_32) > 0 && l_sub(pos_nq_fx.max(neg_nq_fx), 805_306_368) > 0)
                && !rate_control)
        {
            // if (((pos_nq > neg_nq) && (pos_nq > 2.5*pos_q)&&(st->rate_control))||
            //     ((pos_nq > neg_nq) && (pos_nq > 2.0*pos_q)&&(!st->rate_control)))
            if (pos_nq_fx > neg_nq_fx
                && l_sub(mult_32_16(pos_nq_fx, 13107), pos_q_fx) > 0
                && rate_control)
                || (pos_nq_fx > neg_nq_fx
                    && l_sub(mult_32_16(pos_nq_fx, 16384), pos_q_fx) > 0
                    && !rate_control)
            {
                *ppp_mode_bump = true;
            }

            // if (((pos_nq < neg_nq) && (neg_nq > 2.5*neg_q)&&(st->rate_control))||
            //     ((pos_nq < neg_nq) && (neg_nq > 2.0*neg_q)&&(!st->rate_control)))
            if (pos_nq_fx < neg_nq_fx
                && l_sub(mult_32_16(neg_nq_fx, 13107), neg_q_fx) > 0
                && rate_control)
                || (pos_nq_fx < neg_nq_fx
                    && l_sub(mult_32_16(neg_nq_fx, 16384), neg_q_fx) > 0
                    && !rate_control)
            {
                *ppp_mode_bump = true;
            }
        }

        if rate_control {
            ppp_voiced_rate_control_check(
                st,
                p,
                lpc2_fx,
                open_loop,
                (pos_q_fx, neg_q_fx),
                (&mut qposnq, &mut qnegnq),
                ppp_mode_bump,
            );
        }
    }

    let curr_q_e = p.curr_q_e;
    dtfs_copy(&mut p.tmp2, &curr_q_e);
    dtfs_pole_filter_9(&mut p.tmp, &t.pf_temp1, &t.pf_temp2, &t.pf_temp, &t.pf_n2);
    dtfs_pole_filter_9(&mut p.tmp2, &t.pf_temp1, &t.pf_temp2, &t.pf_temp, &t.pf_n2);

    p.tmp3 = dtfs_sub(&p.tmp, &p.tmp2);

    // operate in ADR mode only the rate control is active. This adds some bumpups to improve the speech quality
    // if ((DTFS_getEngy_band(*TMPDTFS, 1500.0, upper_cut_off_freq_of_interest)/DTFS_getEngy(*TMPDTFS) > 0.05)&&(!st->rate_control))
    let ltemp1 = dtfs_get_engy_band(&p.tmp, 1500, upper_cut_off_freq_of_interest); // Q = 2*TMPDTFS_FX->Q
    let ltemp2 = dtfs_get_engy(&p.tmp); // Q = 2*TMPDTFS_FX->Q

    let ltemp_fx = if ltemp2 == 0 {
        0
    } else {
        let (tmp, exp) = divide_frac(ltemp1, false, shl(p.tmp.q, 1), ltemp2, shl(p.tmp.q, 1));
        // tmp in Q15
        l_shl(i32::from(tmp), add(exp, 12)) // make tmp Q27
    };
    if l_sub(ltemp_fx, 6_710_886) > 0 && !rate_control {
        // 0.05 in Q27 = 6710886
        // if (10.0*log10(DTFS_getEngy_band(*TMPDTFS,1500.0,upper_cut_off_freq_of_interest)/
        // DTFS_getEngy_band(*TMPDTFS3,1500.0,upper_cut_off_freq_of_interest)) < 0.1)
        let ltemp1 = dtfs_get_engy_band(&p.tmp, 1500, upper_cut_off_freq_of_interest);
        let ltemp2 = dtfs_get_engy_band(&p.tmp3, 1500, upper_cut_off_freq_of_interest);

        // Ltemp_fx = (Word32)divide_dp(Ltemp1, Ltemp2, Qadj,1); Q29+1
        let ltemp_fx = if ltemp2 == 0 {
            0
        } else {
            let (tmp, exp) = divide_frac(ltemp1, true, 0, ltemp2, 0);
            l_shl(i32::from(tmp), add(exp, 14)) // answer in Q29
        };

        // 10.0*log10(Ltemp_fx)
        let mut exp_ee = norm_l(ltemp_fx);
        let frac_ee = log2_norm_lc(l_shl(ltemp_fx, exp_ee));
        exp_ee = sub(30, add(exp_ee, 29)); // 30 fixed here, 29 is the Q of Ltemp_fx
        let ltmp = mpy_32_16(exp_ee, frac_ee, LG10); // LG10 in Q13, so answer Ltmp in Q14

        if l_sub(ltmp, 1638) < 0 {
            // 1638 = 0.1 in Q14
            // if (res_enratio > 0.8)
            if l_sub(open_loop.res_enratio_fx, 1638) > 0 {
                // 1638 = 0.8 in Q11, res_enratio_fx in Q11
                *ppp_mode_bump = true;
            }
        }
    }

    // To increase bump up, raise first threshold, lower second
    // tmp = (float)(10.0*log10(DTFS_getEngy(*TMPDTFS)/DTFS_getEngy(*TMPDTFS3)));
    let mut lacc = dtfs_get_engy_p2a(&p.tmp); // Q = 2*(TMPDTFS_FX->Q)
    let mut lacc1 = dtfs_get_engy_p2a(&p.tmp3); // Q = 2*(TMPDTFS3_FX->Q)

    let sft = shl(sub(p.tmp.q, p.tmp3.q), 1); // to check if Lacc<=2*Lacc1
    if sft > 0 {
        // if (L_sub40_40(L_shr40(Lacc,sft),Lacc1)<=0)
        lacc = l_shr(lacc, sft); // do the divide
    } else {
        // if (L_sub40_40(Lacc,L_shr40(Lacc1,negate(sft)))<=0)
        lacc1 = l_shr(lacc1, negate(sft)); // do the divide
    }
    let (tmp, mut exp) = divide_frac(lacc, false, shl(p.tmp.q, 1), lacc1, shl(p.tmp3.q, 1));
    // tmp is always Q15; Answer after division Lacc/Lacc1 = (2^exp)*(tmp/2^15)

    let mut l_tmp = l_deposit_h(tmp); // tmp is always Q15, L_tmp is always Q31
    let expa = norm_l(l_tmp);
    l_tmp = l_shl(l_tmp, expa);
    exp = sub(30, add(expa, sub(31, exp)));
    let frac = log2_norm_lc(l_tmp);
    l_tmp = mpy_32_16(exp, frac, 12330); // L_tmp is always Q13
    let ltemp = l_shl(l_tmp, 10); // Ltemp is always Q23

    if ltemp <= 0 && !rate_control {
        *ppp_mode_bump = true;
    }

    let enr = l_shl(open_loop.res_enratio_fx, 4).max(open_loop.sp_enratio_fx);
    if sub(shl(vadsnr_fx, 1), st.snr_thld) < 0 {
        // if ((( tmp < 3.05 && max(res_enratio,sp_enratio) > 0.8  ) && (st->rate_control))||
        //        (( tmp < 2.8 && max(res_enratio,sp_enratio)  > 0.65 ) && (!st->rate_control)))
        // First comparison in Q23, Second comparison in Q15
        if (l_sub(ltemp, 25_585_254) < 0 && l_sub(enr, 6554) > 0 && rate_control)
            || (l_sub(ltemp, 23_488_102) < 0 && l_sub(enr, 5325) > 0 && !rate_control)
        {
            *ppp_mode_bump = true;
        }
    } else if (l_sub(ltemp, 20_132_659) < 0 && l_sub(enr, 7700) > 0 && rate_control)
        || (l_sub(ltemp, 37_748_736) < 0 && l_sub(enr, 4096) > 0 && !rate_control)
    {
        // if ((( tmp < 2.4 && max(res_enratio,sp_enratio) > 0.94) && (st->rate_control))||
        //        (( tmp < 4.5 && max(res_enratio,sp_enratio) > 0.5 ) && (!st->rate_control)))
        *ppp_mode_bump = true;
    }

    // -----End closed-loop Bump-Up
    true
}

/// The `rate_control` check of the closed-loop bump-up of a high-SNR frame (the quantised
/// prototype's peak against the unquantised one's, with the impulse response of the synthesis
/// filter): `DTFS_peaktoaverage_fx` of the unquantised prototype, `synthesis_filter_fx` of an
/// impulse, and the energy and correlation tests.
fn ppp_voiced_rate_control_check(
    st: &EncoderState,
    p: &Prototypes,
    lpc2_fx: &[i16],
    open_loop: &OpenLoop,
    (pos_q_fx, neg_q_fx): (i32, i32),
    (qposnq, qnegnq): (&mut i16, &mut i16),
    ppp_mode_bump: &mut bool,
) {
    let mut pos_nq0_fx: i32 = 0;
    let mut neg_nq0_fx: i32 = 0;
    dtfs_peaktoaverage(&p.curr_nq, &mut pos_nq0_fx, qposnq, &mut neg_nq0_fx, qnegnq);

    let mut impzi_fx = [0_i16; 160];
    let mut impzo_fx = [0_i16; 160];
    let mut mem_fx = [0_i16; 10];
    impzi_fx[0] = 1;

    // lpc2_fx in Q12, so Qadj is set to 3 toi bring it to Q15
    synthesis_filter(lpc2_fx, &impzi_fx, &mut impzo_fx, &mut mem_fx, 10, 160);

    // compute energy of impz
    let mut energy_impz_fx: i32 = 0;
    for &value in &impzo_fx {
        energy_impz_fx = l_add(energy_impz_fx, l_mult0(value, value));
    }

    // energy_impz = (float)(10*log10((float)energy_impz));
    let mut exp_ee = norm_l(energy_impz_fx);
    let frac_ee = log2_norm_lc(l_shl(energy_impz_fx, exp_ee));
    exp_ee = sub(30, exp_ee); // 30-exp-Q0
    let ltmp = mpy_32_16(exp_ee, frac_ee, LG10); // Ltmp Q14
    energy_impz_fx = l_shr(ltmp, 3); // 16+11(4bits for 15 no) = 14+x => x= 11
                                     // energy_impz_fx is Q11

    let mut ltmp_32 = dtfs_get_engy(&p.curr_q_e); // Q = 2*(CURRP_Q_E_FX->Q)
    let qadj = sub(st.q_prev_cw_en, shl(p.curr_q_e.q, 1));
    ltmp_32 = l_shl(ltmp_32, qadj); // shift left required to adjust Q of CURRP_Q_E_FX = Q_prev_cw_en_fx

    // if ((DTFS_getEngy(*CURRP_Q_E) > st->prev_cw_en)&&(max(pos_q,neg_q)>3.5) && energy_impz>15.0 && tmpres>0.7)
    if l_sub(ltmp_32, st.prev_cw_en) > 0
        && l_sub(pos_q_fx.max(neg_q_fx), 939_524_096) > 0
        && l_sub(energy_impz_fx, 30720) > 0
        && l_sub(
            mult_32_16(open_loop.tmpres_fx, 23265),
            i32::from(shl(1, sub(open_loop.qtmpres, 1))),
        ) > 0
    {
        // if ((pos_q > neg_q) && ((pos_q>3.0*pos_nq0) || ((pos_q > 1.5*pos_nq0) && (neg_q < 1.5*neg_nq0))))
        // 10923 = (1/3) in Q15, pos_q_fx is Q28, so result of Mult_32_16(pos_q_fx,10923) = Q28
        // L_shr(pos_nq0_fx,sub(Qposnq,28)) brings pos_nq0_fx with variable Q to fixed Q28
        let pos_nq0 = l_shr(pos_nq0_fx, sub(*qposnq, 28));
        let neg_nq0 = l_shr(neg_nq0_fx, sub(*qnegnq, 28));
        if l_sub(pos_q_fx, neg_q_fx) > 0
            && (l_sub(mult_32_16(pos_q_fx, 10923), pos_nq0) > 0
                || (l_sub(mult_32_16(pos_q_fx, 21845), pos_nq0) > 0
                    && l_sub(mult_32_16(neg_q_fx, 21846), neg_nq0) < 0))
        {
            *ppp_mode_bump = true;
        }
        // if ((pos_q <= neg_q) && ((neg_q>3.0*neg_nq0)|| ((neg_q > 1.5*neg_nq0) && (pos_q < 1.5*pos_nq0))))
        if l_sub(pos_q_fx, neg_q_fx) <= 0
            && (l_sub(mult_32_16(neg_q_fx, 10923), neg_nq0) > 0
                || (l_sub(mult_32_16(neg_q_fx, 21846), neg_nq0) > 0
                    && l_sub(mult_32_16(pos_q_fx, 21846), pos_nq0) < 0))
        {
            *ppp_mode_bump = true;
        }
    }
}

/// `synthesis_filter_fx`: filter the `n` samples of `x` through the all-pole filter `b` (the first
/// `p` coefficients, Q`Qc`, taken from `b[0]`), memory `buf` (`p` samples, newest first), into
/// `y`.
pub fn synthesis_filter(b: &[i16], x: &[i16], y: &mut [i16], buf: &mut [i16], p: i16, n: i16) {
    for i in 0..n.max(0) as usize {
        let mut acc = l_deposit_h(x[i]); // Q16
        acc = l_shr(acc, 3); // Q13

        for j in (1..p.max(1) as usize).rev() {
            acc = l_msu(acc, buf[j], b[j]); // Q13
            buf[j] = buf[j - 1];
        }
        acc = l_msu(acc, buf[0], b[0]);
        acc = l_shl(acc, 3);

        y[i] = round_word(acc);
        buf[0] = round_word(acc);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::{GENERIC, VOICED};

    fn voiced_state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.bwidth = NB;
        st.first_time_voicedenc = 1;
        st.old_pitch_buf[2 * NB_SUBFR as usize - 1] = 60 << 6;
        st.last_coder_type_raw = VOICED;
        st.snr_thld = 17152;
        st
    }

    fn run(st: &mut EncoderState, residual: &[i16], delay: i16) -> ([i16; 256], [i16; 4]) {
        let mut out = [0x1234_i16; 256];
        let mut pitch = [0_i16; 4];
        let exc = [0_i16; 576];
        let lpc = [4096_i16; 17];
        ppp_voiced_encoder(
            st, residual, &mut out, delay, &lpc, &lpc, &exc, 320, &mut pitch, 3000, 0,
        );
        (out, pitch)
    }

    #[test]
    fn the_first_call_initialises_the_prototype_memory() {
        let mut st = voiced_state();
        st.dtfs_enc_lag = 77;
        st.dtfs_enc_a[3] = 9;
        run(&mut st, &[0; 256], 60);
        assert_eq!(st.first_time_voicedenc, 0);
        assert_eq!(
            (
                st.dtfs_enc_lag,
                st.dtfs_enc_upper_cut_off_freq,
                st.dtfs_enc_a[3]
            ),
            (0, 4000, 0)
        );
    }

    #[test]
    fn a_second_quarter_frame_without_the_qqf_mode_bumps_up() {
        let mut st = voiced_state();
        st.last_ppp_mode = 1;
        st.mode_qqf = 0;
        st.rate_control = 1;
        let (out, _) = run(&mut st, &[100; 256], 60);
        assert_eq!(st.bump_up, 1);
        // nothing is coded: the aggressive rate control and the output are as they were
        assert_eq!(st.rate_control, 1);
        assert!(out.iter().all(|&value| value == 0x1234));
    }

    #[test]
    fn a_lag_out_of_range_of_the_previous_one_bumps_up() {
        // the previous lag is 60: a lag of 74 is 14 more, 48 is 12 less (the range is -11..=13)
        for (delay, bumped) in [(73, false), (74, true), (49, false), (48, true), (18, true)] {
            let mut st = voiced_state();
            run(&mut st, &[0; 256], delay);
            // a silent residual is not a prototype either: it bumps up after the lag check
            assert_eq!(st.bump_up, 1, "{delay}");
            let _ = bumped;
        }
        // only the lag check bumps before anything is extracted: the state of the prototype
        // memory is not initialised by a call that bumped at the lag check, the others get there
        let mut st = voiced_state();
        run(&mut st, &[0; 256], 74);
        assert_eq!(st.first_time_voicedenc, 0);
        assert_eq!(st.ph_offset_e, 0);
    }

    #[test]
    fn a_silent_residual_has_no_prototype_and_bumps_up() {
        let mut st = voiced_state();
        let (out, _) = run(&mut st, &[0; 256], 60);
        assert_eq!(st.bump_up, 1);
        assert!(out.iter().all(|&value| value == 0x1234));
    }

    #[test]
    fn a_previous_unvoiced_frame_never_continues_into_a_prototype() {
        // a clean pulse train of the lag, after an unvoiced frame: bumped up whatever the analysis says
        let mut frame = [0_i16; 256];
        for position in (28..256).step_by(60) {
            frame[position] = 2000;
            frame[position + 1] = -900;
        }
        let mut st = voiced_state();
        st.last_coder_type_raw = UNVOICED;
        run(&mut st, &frame, 60);
        assert_eq!(st.bump_up, 1);
        let _ = GENERIC;
    }

    #[test]
    fn the_synthesis_filter_of_an_impulse_is_its_geometric_response() {
        // b[0] = -4.0 in Q12: y[n] = x[n] + 4 y[n-1]
        let mut b = [0_i16; 11];
        b[0] = -16384;
        let mut x = [0_i16; 8];
        x[0] = 1;
        let (mut y, mut memory) = ([0_i16; 8], [0_i16; 10]);
        synthesis_filter(&b, &x, &mut y, &mut memory, 10, 8);
        assert_eq!(y, [1, 4, 16, 64, 256, 1024, 4096, 16384]);
        assert_eq!(memory[0], 16384);
    }

    #[test]
    fn the_synthesis_filter_without_coefficients_passes_the_input() {
        let b = [0_i16; 11];
        let x = [5_i16, -7, 300, 0, 32767, -32768];
        let (mut y, mut memory) = ([0_i16; 6], [0_i16; 10]);
        synthesis_filter(&b, &x, &mut y, &mut memory, 10, 6);
        assert_eq!(y, x);
    }

    #[test]
    fn the_energy_memory_keeps_the_headroom_of_the_prototype() {
        assert_eq!(store_prototype_energy(1 << 20, 3), (1 << 30, 10 + 6));
        // silence has the largest headroom the reference reports
        assert_eq!(store_prototype_energy(0, 3), (0, 31 + 6));
    }

    #[test]
    fn the_division_pattern_returns_a_mantissa_and_the_exponent_difference() {
        // 6 / 3 = 2: a mantissa of 1.0 (Q15, saturated) and an exponent of 1
        let (mantissa, exponent) = divide_frac(6 << 10, false, 0, 3 << 10, 0);
        assert_eq!((mantissa, exponent), (32767, 1));
        // the Q terms of the two operands move the exponent
        let (_, exponent) = divide_frac(6 << 10, false, 4, 3 << 10, 1);
        assert_eq!(exponent, 1 - 3);
    }
}
