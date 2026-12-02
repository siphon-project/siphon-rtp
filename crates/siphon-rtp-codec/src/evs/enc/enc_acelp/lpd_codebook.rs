//! The adaptive and innovative codebook search of the LPD (MODE2) ACELP encoder, and the
//! correlations between the target and the codebook contributions (TS 26.442
//! `lib_enc/enc_acelp.c`; TS 26.445 §5.3.3.1.4 and §5.3.3.1.5).
//!
//! The reference passes the pointer into the parameter array (`Word16 **pt_indice`) that every
//! stage advances; here that is the array `prm` plus the running index `prm_at`. The excitation of
//! the adaptive codebook is read before the subframe (`exc[i_subfr - T0 ..]`), so it takes the whole
//! buffer plus the index of the reference's `exc` pointer (`exc_at`).
//!
//! `Overflow`: nothing here reads it. `Carry`: the pulse indexing accumulates through it and the
//! formant-tilt branch of `cb_shape_fx` reads it, so both take the encoder's [`StlFlags`].

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_24K40, ACELP_FIXED_CDK_NB, FULL_BAND, LOW_PASS, L_FRAME16K, L_INTERPOL2, L_SUBFR,
    L_SUBFR16K, NB_TRACK_FCB_4T, NORMAL_OPERATION, NPMAXPT, PIT_L_INTERPOL6_2, PIT_UP_SAMP,
    PIT_UP_SAMP6,
};
use crate::evs::com::basop_util::{
    basop_util_divide1616_scale, dot_product12_offs, dot_product15_offs, sqrt16,
};
use crate::evs::com::cb_shape::cb_shape;
use crate::evs::com::pred_lt4::pred_lt4;
use crate::evs::com::tools::{
    copy, copy_scale_sig, copy_scale_sig_32_16, e_util_f_convolve, scale_sig,
};
use crate::evs::enc::acelp_enc_util::{e_acelp_conv, e_acelp_toeplitz_mul, e_acelp_weighted_code};
use crate::evs::enc::enc_acelp::{e_acelp_4tsearch, e_acelp_hh_corr, e_acelp_indexing};
use crate::evs::enc::enc_acelpx::e_acelp_4tsearchx;
use crate::evs::rom::{PITCH_INTER4_2, PITCH_INTER6_2, PULSECONFTABLE};
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult, l_shl,
    l_shr, mult_r, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, mac_r, msu_r, StlFlags};

const SUBFR: usize = L_SUBFR as usize;

/// The reference's `ACELP_CbkCorr`: the correlations between the target and the codebook
/// contributions, each a mantissa with its exponent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcelpCbkCorr {
    /// Energy of the target `x`.
    pub xx: i16,
    /// Energy of the adaptive codebook contribution `y1`.
    pub y1y1: i16,
    /// Energy of the fixed codebook contribution `y2`.
    pub y2y2: i16,
    /// Correlation of `x` and `y1`.
    pub xy1: i16,
    /// Correlation of `x` and `y2`.
    pub xy2: i16,
    /// Correlation of `y1` and `y2`.
    pub y1y2: i16,
    pub xx_e: i16,
    pub y1y1_e: i16,
    pub y2y2_e: i16,
    pub xy1_e: i16,
    pub xy2_e: i16,
    pub y1y2_e: i16,
}

/// `E_ACELP_xh_corr`: the correlation `y[i] = sum_{j=i..l} x[j] * h[j - i]` of the target `x` with
/// the impulse response `h`, scaled so the sums of the track maxima cannot saturate. `l_subfr` is
/// at most `L_SUBFR16k`.
pub fn e_acelp_xh_corr(x: &[i16], y: &mut [i16], h: &[i16], l_subfr: i16) {
    let mut y32 = [0i32; L_SUBFR16K as usize];
    let length = usize::try_from(l_subfr).unwrap_or(0);

    // first keep the result on 32 bits and find absolute maximum
    let mut l_tot = l_deposit_l(1);

    for k in 0..4 {
        let mut l_maxloc = l_deposit_l(0);
        let mut i = k;
        while i < length {
            let mut l_tmp = l_mac0(1, x[i], h[0]); // 1 -> to avoid null dn[]
            for j in i..length - 1 {
                l_tmp = l_mac0(l_tmp, x[j + 1], h[j + 1 - i]);
            }

            y32[i] = l_tmp;
            l_tmp = l_abs(l_tmp);
            l_maxloc = l_tmp.max(l_maxloc);
            i += 4;
        }
        // tot += 3*max / 8
        l_maxloc = l_shr(l_maxloc, 2);
        l_tot = l_add(l_tot, l_maxloc); // +max/4
        l_tot = l_add(l_tot, l_shr(l_maxloc, 1)); // +max/8
    }

    // Find the number of right shifts to do on y32[] so that 6.0 x sumation of max of dn[] in
    // each track not saturate.
    let j = sub(norm_l(l_tot), 4 + 16); // 4 -> 16 x tot

    copy_scale_sig_32_16(&y32, y, l_subfr, j);
}

/// `E_ACELP_xy1_corr`: the correlations `<y1,y1>` and `<xn,y1>` between the target `xn` and the
/// filtered adaptive codebook excitation `y1` (common exponent `exp_xn`) into `g_corr`, and the
/// pitch gain (0..1.2, Q14); with `norm_flag` the energy of the pitch contribution is limited.
pub fn e_acelp_xy1_corr(
    xn: &[i16],
    y1: &[i16],
    g_corr: &mut AcelpCbkCorr,
    norm_flag: i16,
    l_subfr: i16,
    exp_xn: i16,
) -> i16 {
    let mut exp_yy: i16 = 0;
    let mut exp_xy: i16 = 0;

    let mut l_off = l_shr(10_737_418, add(exp_xn, exp_xn).min(31)); // 0.01f/2.0f Q31
    l_off = l_off.max(1); // ensure at least a '1'

    // Compute scalar product t1: <y1[] * y1[]>
    let yy = round_word(dot_product15_offs(y1, y1, l_subfr, &mut exp_yy, l_off));

    // Compute scalar product t0: <xn[] * y1[]>
    let mut xy = round_word(dot_product12_offs(
        xn,
        y1,
        l_subfr,
        Some(&mut exp_xy),
        l_off,
    ));

    // Compute doubled format out of the exponent
    let q_xn = shl(sub(15, exp_xn), 1);
    g_corr.y1y1 = yy;
    g_corr.y1y1_e = sub(exp_yy, q_xn);
    g_corr.xy1 = xy;
    g_corr.xy1_e = sub(exp_xy, q_xn);

    // If (xy < 0) gain = 0
    if xy < 0 {
        return 0;
    }

    // compute gain = xy/yy
    xy = mult_r(xy, 0x4000); // Be sure xy < yy
    let mut gain = div_s(xy, yy);

    // (exp_xy + 1 - 1: the -1 puts the gain in Q14)
    let i = sub(exp_xy, exp_yy);
    gain = shl(gain, i); // saturation can occur here

    // if (gain > 1.2) gain = 1.2  in Q14
    gain = gain.min(19661);

    // Limit the energy of pitch contribution
    if norm_flag != 0 {
        let mut exp_tmp: i16 = 0;
        let mut exp_div: i16 = 0;

        // Compute scalar product <xn[],xn[]>
        let mut tmp = round_word(dot_product12_offs(xn, xn, l_subfr, Some(&mut exp_tmp), 1));
        // gain_p_snr = sqrt(<xn,xn>/<y1,y1>)
        tmp = basop_util_divide1616_scale(tmp, yy, &mut exp_div);
        exp_tmp = add(sub(exp_tmp, exp_yy), exp_div);

        tmp = sqrt16(tmp, &mut exp_tmp);

        // Note: shl works as shl or shr.
        exp_tmp = sub(exp_tmp, 1);
        tmp = round_word(l_shl(mpy_32_16_1(1_717_986_944, tmp), exp_tmp)); // ACELP_GAINS_CONST Q31

        gain = gain.min(tmp);
    }

    gain
}

/// `E_ACELP_xy2_corr`: the correlations `<y2,y2>`, `-2<xn,y2>`, `2<y1,y2>` and `<xn,xn>` of the
/// target `xn` and the filtered adaptive excitation `y1` (both Q`exp_xn`+15) with the filtered
/// fixed codebook excitation `y2` (Q9) into `g_corr`.
pub fn e_acelp_xy2_corr(
    xn: &[i16],
    y1: &[i16],
    y2: &[i16],
    g_corr: &mut AcelpCbkCorr,
    l_subfr: i16,
    exp_xn: i16,
) {
    let (mut exp_y2y2, mut exp_xny2, mut exp_y1y2, mut exp_xx) = (0i16, 0i16, 0i16, 0i16);

    // Compute scalar product <y2[],y2[]>
    let y2y2 = extract_h(dot_product15_offs(y2, y2, l_subfr, &mut exp_y2y2, 5243)); // 0.01f Q19

    // L_off = 1L;
    let mut l_off = l_shr(10_737_418, sub(30 - 9, exp_xn)); // 0.01f/2.0f Q31

    // Compute scalar product <xn[],y2[]>
    let xny2 = extract_h(dot_product12_offs(
        xn,
        y2,
        l_subfr,
        Some(&mut exp_xny2),
        l_off,
    ));

    // Compute scalar product <y1[],y2[]>
    let y1y2 = extract_h(dot_product12_offs(
        y1,
        y2,
        l_subfr,
        Some(&mut exp_y1y2),
        l_off,
    ));

    // Compute scalar product <xn[],xn[]>
    l_off = l_shr(21_474_836, 31.min(sub(30, shl(exp_xn, 1)))); // 0.01f Q31
    let xx = extract_h(dot_product12_offs(
        xn,
        xn,
        l_subfr,
        Some(&mut exp_xx),
        l_off,
    ));

    g_corr.y2y2 = y2y2;
    g_corr.y2y2_e = exp_y2y2;
    g_corr.xy2 = xny2;
    g_corr.xy2_e = exp_xny2;
    g_corr.y1y2 = y1y2;
    g_corr.y1y2_e = exp_y1y2;
    g_corr.xx = xx;
    g_corr.xx_e = exp_xx;
}

/// `E_ACELP_codebook_target_update`: the target `x2` of the codebook search, `x` less the
/// contribution `gain * y` (`gain` Q14, non-negative).
pub fn e_acelp_codebook_target_update(
    x: &[i16],
    x2: &mut [i16],
    y: &[i16],
    gain: i16,
    l_subfr: i16,
) {
    let q15_flag = i16::from(sub(gain, 1 << 14) < 0);
    let gain = shl(gain, q15_flag);

    for i in 0..usize::try_from(l_subfr).unwrap_or(0) {
        let mut l_tmp = l_deposit_h(x[i]);
        if q15_flag == 0 {
            l_tmp = l_msu(l_tmp, y[i], gain);
        }
        x2[i] = msu_r(l_tmp, y[i], gain);
    }
}

/// `E_ACELP_4t`: the 20, 36, 44, 52, 64, 72 or 88 bit algebraic codebook of 4 tracks of 16
/// positions (`cdk_index` selects the pulse configuration of `PulseConfTable`): searches the
/// pulses (by the autocorrelation method `r` when `acelpautoc`, else by the covariance of the
/// impulse response `h`), writes the code `code` (Q9) and the index words into `index`.
///
/// `dn`, the correlation of the target with the impulse response, is made positive in place.
pub fn e_acelp_4t(
    dn: &mut [i16],
    cn: &[i16],
    h: &[i16],
    r: &[i16],
    acelpautoc: i8,
    code: &mut [i16],
    cdk_index: i16,
    index: &mut [i16],
    l_frame: i16,
    last_l_frame: i16,
    total_brate: i32,
    i_subfr: i16,
    flags: &mut StlFlags,
) {
    let mut ind = [0i16; NPMAXPT as usize * 4];
    let mut y = [0i16; SUBFR];
    let mut words = [0u16; 9];

    // The reference indexes `PulseConfTable` by `cdk_index`, which `BITS_ALLOC_config_acelp`
    // keeps below `ACELP_FIXED_CDK_NB`.
    let table_index = usize::try_from(cdk_index)
        .unwrap_or(0)
        .min(ACELP_FIXED_CDK_NB as usize - 1);
    let mut config = PULSECONFTABLE[table_index];

    if sub(l_frame, last_l_frame) != 0
        && total_brate == i32::from(ACELP_24K40)
        && i32::from(i_subfr) < 5 * i32::from(L_SUBFR)
    {
        config.nbiter = sub(config.nbiter, 1);
        config.nbiter = config.nbiter.max(1);
    }

    if acelpautoc != 0 {
        e_acelp_4tsearchx(dn, cn, r, code, &config, &mut ind);
    } else {
        e_acelp_4tsearch(dn, cn, h, code, &config, &mut ind, &mut y);
    }
    e_acelp_indexing(code, &config, NB_TRACK_FCB_4T, &mut words, flags);

    // the reference writes `ceil(bits / 16)` 16-bit words into the parameter array
    let wordcnt = usize::try_from(shr(add(config.bits, 15), 4))
        .unwrap_or(0)
        .min(words.len());
    for (word, slot) in words[..wordcnt].iter().zip(index.iter_mut()) {
        *slot = *word as i16;
    }
}

/// `E_ACELP_adaptive_codebook`: the adaptive codebook: the past excitation at lag `t0 + t0_frac /
/// t0_res` (`exc[exc_at + i_subfr ..]`, Q_new, interpolated in place), its filtering by `h1` into
/// `y1`, the pitch gain (Q14) and its correlations `g_corr` with the target `xn`; `mode` selects
/// between the unfiltered (`FULL_BAND`), low-pass filtered (`LOW_PASS`) and the better of both
/// (`NORMAL_OPERATION`, whose choice is written to the parameters). `lp_select` returns the choice.
///
/// `exc_at` is the index the reference's `exc` pointer points at; the excitation before it is read.
pub fn e_acelp_adaptive_codebook(
    exc: &mut [i16],
    exc_at: usize,
    t0: i16,
    mut t0_frac: i16,
    t0_res: i16,
    t0_res_max: i16,
    mode: i16,
    i_subfr: i16,
    l_subfr: i16,
    l_frame: i16,
    h1: &[i16],
    clip_gain: i16,
    xn: &[i16],
    y1: &mut [i16],
    g_corr: &mut AcelpCbkCorr,
    prm: &mut [i16],
    prm_at: &mut usize,
    pitch_gain: &mut i16,
    exp_xn: i16,
    rf_mode: i16,
    rf_coder_type: i16,
    lp_select: &mut i16,
) {
    let mut y2 = [0i16; SUBFR];
    let mut xn2 = [0i16; SUBFR];
    let mut code = [0i16; SUBFR];
    let mut g_corr2 = AcelpCbkCorr::default();
    let mut gain1 = 0i16;
    let mut exp_ener: i16 = 0;
    let mut l_ener = l_deposit_l(0);
    let subframe = exc_at + usize::try_from(i_subfr).unwrap_or(0);
    let length = usize::try_from(l_subfr).unwrap_or(0);

    let use_prev_sf_pit_gain = rf_mode == 1 && rf_coder_type == 100;

    // find pitch excitation
    if sub(t0_res, shr(t0_res_max, 1)) == 0 {
        t0_frac = shl(t0_frac, 1);
    }

    let (pitch_inter, pit_l_interpol, pit_up_samp): (&[i16], i16, i16) =
        if sub(t0_res_max, 6) == 0 && rf_mode == 0 {
            (&PITCH_INTER6_2, PIT_L_INTERPOL6_2, PIT_UP_SAMP6)
        } else {
            (&PITCH_INTER4_2, L_INTERPOL2, PIT_UP_SAMP)
        };

    pred_lt4(
        exc,
        subframe,
        t0,
        t0_frac,
        L_SUBFR + 1,
        pitch_inter,
        pit_l_interpol,
        pit_up_samp,
    );

    if sub(mode, NORMAL_OPERATION) == 0 || sub(mode, FULL_BAND) == 0 {
        e_util_f_convolve(&exc[subframe..], h1, y1, l_subfr);

        if !use_prev_sf_pit_gain {
            gain1 = e_acelp_xy1_corr(xn, y1, g_corr, 1, l_subfr, exp_xn);

            // clip gain if necessary to avoid problem at decoder
            if clip_gain != 0 && sub(gain1, 15565) > 0 {
                gain1 = 15565; // 0.95f Q14
            }
            *pitch_gain = gain1;
        }

        // find energy of new target xn2[]
        e_acelp_codebook_target_update(xn, &mut xn2, y1, gain1, l_subfr);
        l_ener = dot_product12_offs(&xn2, &xn2, l_subfr, Some(&mut exp_ener), 0);
        l_ener = l_shr(l_ener, sub(31, exp_ener));
    }

    // - find pitch excitation filtered by 1st order LP filter.
    // - find filtered pitch exc. y2[]=exc[] convolved with h1[])
    // - compute pitch gain2
    let select;
    if sub(mode, NORMAL_OPERATION) == 0 || sub(mode, LOW_PASS) == 0 {
        // find pitch excitation with lp filter
        let mut fac_m: i16 = 20972; // 0.64f Q15
        if sub(l_frame, L_FRAME16K) == 0 {
            fac_m = 19005; // 0.58f Q15
        }
        // fac_n = 0.5*(1.0-fac_m);
        let fac_n = mult_r(sub(0x7FFF, fac_m), 0x4000);
        for i in 0..length {
            let mut l_tmp = l_mult(fac_n, exc[subframe + i - 1]);
            l_tmp = l_mac(l_tmp, fac_m, exc[subframe + i]);
            code[i] = mac_r(l_tmp, fac_n, exc[subframe + i + 1]);
        }
        e_util_f_convolve(&code, h1, &mut y2, l_subfr);
        let mut gain2 = e_acelp_xy1_corr(xn, &y2, &mut g_corr2, 1, l_subfr, exp_xn);

        // clip gain if necessary to avoid problem at decoder
        if clip_gain != 0 && sub(gain2, 15565) > 0 {
            gain2 = 15565; // 0.95f Q14
        }

        // find energy of new target xn2[]
        e_acelp_codebook_target_update(xn, &mut xn2, &y2, gain2, l_subfr);
        let mut l_tmp = dot_product12_offs(&xn2, &xn2, l_subfr, Some(&mut exp_ener), 0);
        l_tmp = l_shr(l_tmp, sub(31, exp_ener));

        // use the best prediction (minimise quadratic error).
        if sub(mode, LOW_PASS) == 0 || l_tmp < l_ener {
            // use the lp filter for pitch excitation prediction
            select = LOW_PASS;
            copy(&code, &mut exc[subframe..], l_subfr);
            copy(&y2, y1, l_subfr);
            *pitch_gain = gain2;
            g_corr.y1y1 = g_corr2.y1y1;
            g_corr.xy1 = g_corr2.xy1;
            g_corr.y1y1_e = g_corr2.y1y1_e;
            g_corr.xy1_e = g_corr2.xy1_e;
        } else {
            // no filter used for pitch excitation prediction
            select = FULL_BAND;
            *pitch_gain = gain1;
        }

        if sub(mode, NORMAL_OPERATION) == 0 {
            prm[*prm_at] = select;
            *prm_at += 1;
        }
    } else {
        // no filter used for pitch excitation prediction
        select = FULL_BAND;
    }
    *lp_select = select;
}

/// `E_ACELP_innovative_codebook`: the innovative (algebraic) codebook of one subframe: the target
/// `xn2` less the pitch contribution, the impulse response `h2` shaped like the code, the search
/// by [`e_acelp_4t`] with the pulse configuration `mode` (the index words are written to `prm` at
/// `prm_at`, which advances by 8), the filtered code `y2` (Q9) and the shaped code `code` (Q9).
///
/// `exc` is the excitation of the frame from its first sample (`exc[i_subfr..]` is read, only
/// when `acelpautoc` is 0), `aq` the quantised LP filter of the subframe.
pub fn e_acelp_innovative_codebook(
    exc: &[i16],
    t0: i16,
    t0_frac: i16,
    t0_res: i16,
    gain_pit: i16,
    tilt_code: i16,
    mode: i16,
    formant_enh: i16,
    formant_tilt: i16,
    formant_enh_num: i16,
    formant_enh_den: i16,
    pitch_sharpening: i16,
    pre_emphasis: i16,
    phase_scrambling: i16,
    i_subfr: i16,
    aq: &[i16],
    h1: &[i16],
    xn: &[i16],
    cn: &[i16],
    y1: &[i16],
    y2: &mut [i16],
    acelpautoc: i8,
    prm: &mut [i16],
    prm_at: &mut usize,
    code: &mut [i16],
    shift: i16,
    l_frame: i16,
    last_l_frame: i16,
    total_brate: i32,
    flags: &mut StlFlags,
) {
    let mut xn2 = [0i16; SUBFR]; // Q_xn
    let mut cn2 = [0i16; SUBFR]; // Q_xn
    let mut dn = [0i16; SUBFR]; // Rw2*cn2
    let mut h2 = [0i16; SUBFR]; // 4Q11
    let mut rw2 = [0i16; SUBFR];

    let mut pitch = t0;
    if sub(t0_frac, shr(t0_res, 1)) > 0 {
        pitch = add(pitch, 1);
    }

    // Update target vector for ACELP codebook search
    e_acelp_codebook_target_update(xn, &mut xn2, y1, gain_pit, L_SUBFR);

    // Include fixed-gain pitch contribution into impulse resp. h1[]
    copy_scale_sig(h1, &mut h2, L_SUBFR, sub(-3, shift)); // h2 1Q14+shift -> 4Q11, 1bit of headroom for Residu and xh_corr

    cb_shape(
        pre_emphasis,
        pitch_sharpening,
        phase_scrambling,
        formant_enh,
        formant_tilt,
        formant_enh_num,
        formant_enh_den,
        aq,
        &mut h2,
        tilt_code,
        pitch,
        1,
        flags,
    );

    // Correlation between target xn2[] and impulse response h1[]
    if acelpautoc != 0 {
        // h2: 4Q11, Rw2: (Rw2_e)Q
        e_acelp_hh_corr(&h2, &mut rw2, L_SUBFR, 3);

        e_acelp_conv(&xn2, &h2, &mut cn2);

        // dn_e -> Rw2_e*Q_xn
        let pulses = i16::from(PULSECONFTABLE[usize::try_from(mode).unwrap_or(0)].nb_pulse);
        e_acelp_toeplitz_mul(&rw2, &cn2, &mut dn, L_SUBFR, i16::from(sub(pulses, 24) > 0));
    } else {
        e_acelp_codebook_target_update(
            cn,
            &mut cn2,
            &exc[usize::try_from(i_subfr).unwrap_or(0)..],
            gain_pit,
            L_SUBFR,
        );
        scale_sig(&mut cn2, L_SUBFR, shift);
        e_acelp_xh_corr(&xn2, &mut dn, &h2, L_SUBFR);
    }

    // Innovative codebook search
    e_acelp_4t(
        &mut dn,
        &cn2,
        &h2,
        &rw2,
        acelpautoc,
        code,
        mode,
        &mut prm[*prm_at..],
        l_frame,
        last_l_frame,
        total_brate,
        i_subfr,
        flags,
    );

    *prm_at += 8;

    // Generate weighted code
    e_acelp_weighted_code(code, &h2, 11, y2);

    // Add the fixed-gain pitch contribution to code[].
    cb_shape(
        pre_emphasis,
        pitch_sharpening,
        phase_scrambling,
        formant_enh,
        formant_tilt,
        formant_enh_num,
        formant_enh_den,
        aq,
        code,
        tilt_code,
        pitch,
        1,
        flags,
    );
}
