//! The encoder's side of the prototype analysis (TS 26.442 `lib_com/wi_fx.c`; TS 26.445 §5.2.3.4):
//! the difference of two prototypes, the correlation between them, the time- and frequency-domain
//! alignment searches, the band and peak-to-average energies of a prototype and the extraction of
//! the pitch period prototype from the residual (`ppp_extract_pitch_period_fx`).
//!
//! Harmonic indices are bounded by `lag / 2 <= MAX_LAG_PIT / 2 < MAXLAG_WI` on every path the
//! encoder takes; a read at or past the array end (which the reference would make out of bounds)
//! gives 0 ([`harmonic`]).

use super::{at, dtfs_zero_padd, DtfsStructure, LAG_MAX};
use crate::evs::cnst::{L_FRAME, MIN_32};
use crate::evs::com::math_op::isqrt_lc;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult,
    l_negate, l_shl, l_shr, l_sub, mult_r, negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `CUTFREE_ABS_RANGE_Q3`: the absolute part of the cut-free range of the prototype, Q3.
const CUTFREE_ABS_RANGE_Q3: i32 = 48;
/// `CUTFREE_REL_RANGE_Q2`: the relative part of the cut-free range of the prototype, Q2.
const CUTFREE_REL_RANGE_Q2: i16 = 1;

/// The harmonic `k` of an amplitude array, 0 past the end.
#[inline]
fn harmonic(values: &[i16; LAG_MAX], k: i16) -> i16 {
    usize::try_from(k)
        .ok()
        .and_then(|k| values.get(k))
        .copied()
        .unwrap_or(0)
}

/// `a[k]^2 + b[k]^2` accumulated into `en_fx` with `L_mac0`.
#[inline]
fn add_harmonic_energy(en_fx: i32, x_fx: &DtfsStructure, k: i16) -> i32 {
    let a = harmonic(&x_fx.a, k);
    let b = harmonic(&x_fx.b, k);
    l_mac0(l_mac0(en_fx, a, a), b, b)
}

/// `DTFS_sub_fx`: the difference `X1 - X2` of two prototypes, in the Q of the one with the lower
/// Q (`X2`'s when `X1.Q` is the larger). The reference leaves the harmonics above `X1.lag / 2` of
/// its result uninitialised; they are 0 here, and no caller reads them. `Fs` is not set by the
/// reference (0 here).
#[must_use]
pub fn dtfs_sub(x1: &DtfsStructure, x2: &DtfsStructure) -> DtfsStructure {
    let mut tmp = super::dtfs_new();
    tmp.fs = 0;
    let sft = sub(x1.q, x2.q);
    let tmp_loop = shr(x1.lag, 1);

    let mut i: i16 = 0;
    if sft > 0 {
        while i <= tmp_loop && (i as usize) < LAG_MAX {
            let iu = i as usize;
            tmp.a[iu] = sub(shr(x1.a[iu], sft), x2.a[iu]);
            tmp.b[iu] = sub(shr(x1.b[iu], sft), x2.b[iu]);
            i += 1;
        }
        tmp.q = x2.q;
    } else {
        while i <= tmp_loop && (i as usize) < LAG_MAX {
            let iu = i as usize;
            tmp.a[iu] = sub(x1.a[iu], shl(x2.a[iu], sft));
            tmp.b[iu] = sub(x1.b[iu], shl(x2.b[iu], sft));
            i += 1;
        }
        tmp.q = x1.q;
    }
    tmp.lag = x1.lag.max(x2.lag);
    tmp.nh = x1.nh.max(x2.nh);
    tmp.nh_4khz = x1.nh_4khz.max(x2.nh_4khz);
    tmp.upper_cut_off_freq_of_interest = x1.upper_cut_off_freq_of_interest;
    tmp.upper_cut_off_freq = x1.upper_cut_off_freq;
    tmp
}

/// The first harmonic `k` in `start..=half_lag` with `k * 12800 >= limit` (the reference's
/// `L_mult(k, 12800)` against `L_lband` / `L_hband`), or `half_lag + 1` when none is.
#[inline]
fn first_harmonic_at_or_above(start: i16, half_lag: i16, limit: i32) -> i16 {
    let mut k = start;
    while k <= half_lag {
        let freq_fx = l_mult(k, 12800);
        if l_sub(freq_fx, limit) >= 0 {
            break;
        }
        k += 1;
    }
    k
}

/// `DTFS_freq_corr_fx`: the normalised correlation of the harmonics of two prototypes between the
/// frequencies `lband` and `hband`, a mantissa in Q`*q_out` (the reference takes `X1` by value:
/// the zero padding of a shorter `X1` stays local).
pub fn dtfs_freq_corr(
    mut x1_dtfs_fx: DtfsStructure,
    x2_dtfs_fx: &DtfsStructure,
    lband: i16,
    hband: i16,
    q_out: &mut i16,
) -> i32 {
    if sub(x1_dtfs_fx.lag, x2_dtfs_fx.lag) < 0 {
        dtfs_zero_padd(x2_dtfs_fx.lag, &mut x1_dtfs_fx);
    }

    let mut corr_fx = l_deposit_l(0);

    let l_lband = l_mult(lband, x2_dtfs_fx.lag);
    let l_hband = l_mult(hband, x2_dtfs_fx.lag);
    let half_lag = shr(x2_dtfs_fx.lag, 1).min(x2_dtfs_fx.nh_4khz);

    // get lband and hband
    let lk = first_harmonic_at_or_above(0, half_lag, l_lband);
    let hk = first_harmonic_at_or_above(0, half_lag, l_hband);

    let mut k = lk;
    while k < hk {
        corr_fx = l_mac0(
            corr_fx,
            harmonic(&x1_dtfs_fx.a, k),
            harmonic(&x2_dtfs_fx.a, k),
        ); // Q(1)
        corr_fx = l_mac0(
            corr_fx,
            harmonic(&x1_dtfs_fx.b, k),
            harmonic(&x2_dtfs_fx.b, k),
        ); // Q(1)
        k += 1;
    }

    let mut qr = norm_l(corr_fx);
    if corr_fx == 0 {
        qr = 31;
    }

    let mut e1_fx = round_word(l_shl(corr_fx, qr)); // Q(Qr-16)
    let mut num = l_mult0(e1_fx, e1_fx); // Q(2+2*Qr-32+1)
    let q_num = sub(shl(add(add(x1_dtfs_fx.q, x2_dtfs_fx.q), qr), 1), 32);

    let mut e_fx = dtfs_get_engy_band(&x1_dtfs_fx, lband, hband); // Q(1)
    let mut q1 = norm_l(e_fx);
    if e_fx == 0 {
        q1 = 31;
    }
    e1_fx = round_word(l_shl(e_fx, q1)); // Q(1+Q1-16)

    e_fx = dtfs_get_engy_band(x2_dtfs_fx, lband, hband); // Q(1)
    let mut q2 = norm_l(e_fx);
    if e_fx == 0 {
        q2 = 31;
    }
    let e2_fx = round_word(l_shl(e_fx, q2)); // Q(1+Q2-16)

    let den = l_mult0(e1_fx, e2_fx); // Q(2+Q1+Q2-32+1)
    let q_den = sub(
        add(shl(add(x2_dtfs_fx.q, x1_dtfs_fx.q), 1), add(q1, q2)),
        32,
    );

    num = num.max(1);

    if num == 0 {
        *q_out = 31;
        return 0;
    }

    let mut expa = norm_l(num);
    let fraca = extract_h(l_shl(num, expa));
    expa = sub(30, add(expa, q_num));

    let mut expb = norm_l(den);
    let mut fracb = round_word(l_shl(den, expb));
    expb = sub(30, add(expb, q_den));

    let scale = shr(sub(fraca, fracb), 15);
    fracb = shl(fracb, scale);
    expb = sub(expb, scale);

    let tmp = div_s(fracb, fraca);
    let mut exp = sub(expb, expa);

    let l_tmp = isqrt_lc(l_deposit_h(tmp), &mut exp); // Q(31-exp)
    let result = if corr_fx > 0 {
        l_add(l_tmp, 0)
    } else {
        l_negate(l_tmp)
    };
    *q_out = sub(30, exp);
    result
}

/// `DTFS_alignment_extract_td_fx`: the shift (-`lag/8`..`lag/8`, at least 4 either way) of the
/// period `x2` that best correlates with `x1`, in the time domain.
#[must_use]
pub fn dtfs_alignment_extract_td(x1: &[i16], x2: &[i16], lag: i16) -> i16 {
    let mut maxcorr = l_add(MIN_32, 0);
    let a_diff_fx = 4.max(shr(lag, 3));

    let mut idx: i16 = 0;
    let mut j = negate(a_diff_fx);
    while j <= a_diff_fx {
        let mut corr = l_deposit_l(0);
        for k in 0..lag.max(0) {
            let index = (i32::from(k) - i32::from(j) + i32::from(lag)) % i32::from(lag);
            let value = usize::try_from(index)
                .ok()
                .and_then(|index| x2.get(index))
                .copied()
                .unwrap_or(0);
            corr = l_mac(corr, x1.get(k as usize).copied().unwrap_or(0), value);
        }
        if l_sub(corr, maxcorr) > 0 {
            idx = j;
            maxcorr = l_add(corr, 0);
        }
        j += 1;
    }
    idx
}

/// `DTFS_alignment_fine_new_fx`: the shift (Q2, -76 to 80 in steps of 4) of `X2` that best aligns
/// it with `X1`, from the cross-spectrum weighted towards small shifts (the reference takes `X1`
/// by value: the zero padding of a shorter `X1` stays local).
pub fn dtfs_alignment_fine_new(
    mut x1_fx: DtfsStructure,
    x2_fx: &DtfsStructure,
    s_fx: &[i16],
    c_fx: &[i16],
) -> i16 {
    let mut ab1 = [0_i16; LAG_MAX];
    let mut ab2 = [0_i16; LAG_MAX];

    if sub(x1_fx.lag, x2_fx.lag) < 0 {
        dtfs_zero_padd(x2_fx.lag, &mut x1_fx);
    }

    let mut maxcorr_fx = l_add(MIN_32, 0);
    let mut qmaxcorr: i16 = 0;
    let half_lag = shr(x2_fx.lag, 1).min(x2_fx.nh);

    let mut k: i16 = 0;
    while k <= half_lag && (k as usize) < LAG_MAX {
        let ku = k as usize;
        ab1[ku] = round_word(l_mac(
            l_mult(x1_fx.a[ku], x2_fx.a[ku]),
            x1_fx.b[ku],
            x2_fx.b[ku],
        ));
        ab2[ku] = round_word(l_msu(
            l_mult(x1_fx.b[ku], x2_fx.a[ku]),
            x1_fx.a[ku],
            x2_fx.b[ku],
        ));
        k += 1;
    }

    let modulus = 4 * i32::from(x2_fx.lag);
    let mut fshift_fx: i16 = 0;
    let mut n: i16 = -76;
    while n <= 80 {
        // n is Q2
        let mut corr_fx = l_deposit_l(0);
        let mut temp: i16 = 0;
        let mut temp1 = n;

        if n < 0 {
            temp1 = add(temp1, shl(x2_fx.lag, 2)); // avoid negative
        }

        let mut k: i16 = 0;
        while k <= half_lag && (k as usize) < LAG_MAX {
            let ku = k as usize;
            corr_fx = l_mac(corr_fx, ab1[ku], at(c_fx, i32::from(temp), modulus));
            corr_fx = l_mac(corr_fx, ab2[ku], at(s_fx, i32::from(temp), modulus));
            temp = add(temp, temp1);
            k += 1;
        }
        temp = sub(32767, extract_l(l_shr(l_mult(82, abs_s(n)), 1))); // Q15
        let mut qcorr = norm_l(corr_fx);
        if corr_fx == 0 {
            qcorr = 31;
        }

        temp1 = round_word(l_shl(corr_fx, qcorr)); // Q(Qcorr-16)
        let wcorr_fx = l_mult(temp1, temp); // Q(Qcorr-16+15+1)=Q(Qcorr)

        let diff_corr = if sub(qmaxcorr, qcorr) >= 0 {
            l_sub(wcorr_fx, l_shl(maxcorr_fx, sub(qcorr, qmaxcorr))) // Qcorr
        } else {
            l_sub(l_shl(wcorr_fx, sub(qmaxcorr, qcorr)), maxcorr_fx) // Qmaxcorr
        };

        if diff_corr > 0 {
            fshift_fx = n;
            maxcorr_fx = l_shl(corr_fx, qcorr); // Qcorr
            qmaxcorr = qcorr;
        }
        n += 4;
    }

    fshift_fx
}

/// `DTFS_getEngy_P2A_fx`: the energy of the prototype for the peak-to-average ratios, Q`2·X.Q`.
#[must_use]
pub fn dtfs_get_engy_p2a(x_fx: &DtfsStructure) -> i32 {
    let mut en_fx: i32 = 0;

    let half_lag_fx = shr(sub(x_fx.lag, 1), 1).min(x_fx.nh);
    let mut k: i16 = 1;
    while k <= half_lag_fx {
        en_fx = add_harmonic_energy(en_fx, x_fx, k);
        k += 1;
    }
    en_fx = l_shr(en_fx, 1);
    en_fx = l_mac0(en_fx, x_fx.a[0], x_fx.a[0]);
    // IF (X_fx->lag_fx%2 == 0)
    if x_fx.lag & 1 == 0 {
        en_fx = add_harmonic_energy(en_fx, x_fx, k);
    }

    en_fx // 2*X1.Q
}

/// The tail of `DTFS_getEngy_band_fx` / `DTFS_getEngy_band_wb_fx` after the harmonic sum: the DC
/// term when the band starts at 0 and the Nyquist harmonic (`k`, the first harmonic past the
/// band) when the period is even and the band reaches the upper cut-off.
#[inline]
fn band_energy_tail(mut en_fx: i32, x_fx: &DtfsStructure, lband: i16, hband: i16, k: i16) -> i32 {
    if lband == 0 {
        en_fx = l_mac0(en_fx, x_fx.a[0], x_fx.a[0]); // 2*X1.Q+1
    }

    // IF ((X_fx.lag_fx%2 == 0) && (hband == X_fx.upper_cut_off_freq_fx))
    if x_fx.lag & 1 == 0 && hband == x_fx.upper_cut_off_freq {
        en_fx = add_harmonic_energy(en_fx, x_fx, k);
    }
    en_fx
}

/// `DTFS_getEngy_band_fx`: the energy of the harmonics between `lband` and `hband` (Hz, up to
/// 4 kHz), Q`2·X.Q`.
#[must_use]
pub fn dtfs_get_engy_band(x_fx: &DtfsStructure, lband: i16, hband: i16) -> i32 {
    let l_lband = l_mult(lband, x_fx.lag);
    let l_hband = l_mult(hband, x_fx.lag);
    let half_lag = shr(sub(x_fx.lag, 1), 1).min(x_fx.nh_4khz);

    // get lband and hband
    let lk = first_harmonic_at_or_above(1, half_lag, l_lband);
    let hk = first_harmonic_at_or_above(1, half_lag, l_hband);

    let mut en_fx: i32 = 0;
    let mut k = lk;
    while k < hk {
        en_fx = add_harmonic_energy(en_fx, x_fx, k); // 2*X1.Q+1
        k += 1;
    }

    band_energy_tail(en_fx, x_fx, lband, hband, k) // 2*X1.Q
}

/// `DTFS_getEngy_band_wb_fx`: [`dtfs_get_engy_band`] for bands up to 6.4 kHz, Q`2·X.Q + 1`.
#[must_use]
pub fn dtfs_get_engy_band_wb(x_fx: &DtfsStructure, lband: i16, hband: i16) -> i32 {
    let l_lband = l_mult(lband, x_fx.lag);
    let l_hband = l_mult(hband, x_fx.lag);
    let half_lag = shr(sub(x_fx.lag, 1), 1);

    // get lband and hband
    let lk = first_harmonic_at_or_above(1, half_lag, l_lband);
    let hk = first_harmonic_at_or_above(1, half_lag, l_hband);

    let mut en_fx: i32 = 0;
    let mut k = lk;
    while k < hk {
        en_fx = add_harmonic_energy(en_fx, x_fx, k); // 2*X1.Q+1
        k += 1;
    }
    en_fx = l_shr(en_fx, 1); // 2*X1.Q+1

    band_energy_tail(en_fx, x_fx, lband, hband, k) // 2*X1.Q+1
}

/// `DTFS_peaktoaverage_fx`: the peak-to-average amplitude ratio of the positive (`pos_fx`, Q
/// `*q_pos`) and the negative (`neg_fx`, Q`*q_neg`) peaks of the prototype's time signal. The
/// reference leaves `*Qpos` and `*Qneg` as they were when the prototype has no energy (the
/// ratios are 0 then).
pub fn dtfs_peaktoaverage(
    x_fx: &DtfsStructure,
    pos_fx: &mut i32,
    q_pos: &mut i16,
    neg_fx: &mut i32,
    q_neg: &mut i16,
) {
    let mut time_fx = [0_i16; 256];
    let mut max_pos_en_fx: i32 = 0;
    let mut max_neg_en_fx: i32 = 0;

    let l_sum = dtfs_get_engy_p2a(x_fx); // 2Q
    super::dtfs_fast_fs_inv(x_fx, &mut time_fx, 256, 8);

    for &sample in &time_fx {
        let l_temp = l_mult(sample, sample); // Q(1)

        if sample >= 0 {
            if l_sub(l_temp, max_pos_en_fx) > 0 {
                max_pos_en_fx = l_temp; // Q(1)
            }
        } else if l_sub(l_temp, max_neg_en_fx) > 0 {
            max_neg_en_fx = l_temp; // Q(1)
        }
    }

    if l_sum == 0 {
        *pos_fx = 0;
        *neg_fx = 0;
        return;
    }

    if max_pos_en_fx == 0 {
        *pos_fx = 0;
        *q_pos = 31;
    } else {
        let (value, q) = peak_ratio(max_pos_en_fx, l_sum, x_fx.q);
        *pos_fx = value;
        *q_pos = q;
    }

    if max_neg_en_fx == 0 {
        *neg_fx = 0;
        *q_neg = 31;
    } else {
        let (value, q) = peak_ratio(max_neg_en_fx, l_sum, x_fx.q);
        *neg_fx = value;
        *q_neg = q;
    }
}

/// `sqrt(peak energy / average energy)` of `DTFS_peaktoaverage_fx`: the mantissa and its Q.
fn peak_ratio(max_en_fx: i32, l_sum: i32, q: i16) -> (i32, i16) {
    let mut expa = norm_l(max_en_fx);
    let fraca = extract_h(l_shl(max_en_fx, expa));
    expa = sub(30, add(expa, 1));

    let mut expb = norm_l(l_sum);
    let mut fracb = round_word(l_shl(l_sum, expb));
    expb = sub(30, add(expb, shl(q, 1)));

    let scale = shr(sub(fraca, fracb), 15);
    fracb = shl(fracb, scale);
    expb = sub(expb, scale);

    let tmp = div_s(fracb, fraca);
    let mut exp = sub(expb, expa);

    let l_tmp = isqrt_lc(l_deposit_h(tmp), &mut exp); // Q(31-exp)
    (l_tmp, sub(31, exp))
}

/// `ppp_extract_pitch_period_fx`: the prototype of the pitch period `l` from the last `l` samples
/// of the residual `inp` (`L_FRAME` samples, Q`qres`) into `out`, with the spike taken away from
/// the edge (grabbed from one lag before) and the energy adjusted to the period's. Returns
/// `spike_near_edge`; `*out_of_bound` is set when no prototype can be extracted (`out` is not
/// written then).
pub fn ppp_extract_pitch_period(
    inp: &[i16],
    out: &mut [i16],
    l: i16,
    out_of_bound: &mut i16,
    qres: i16,
) -> i16 {
    let lu = l.max(0) as usize;
    let frame = L_FRAME as usize;
    let start = frame.saturating_sub(lu);
    // the last l samples of the frame; the reference's `ptr`
    let ptr = |i: usize| {
        start
            .checked_add(i)
            .and_then(|index| inp.get(index))
            .copied()
            .unwrap_or(0)
    };

    let mut spike: i16 = 0;
    let mut max: i16 = 0;
    let mut spike_near_edge: i16 = 0;
    let mut pos_max: i16 = -0x8000;
    let mut neg_max: i16 = 0;
    let mut spike_pos: i16 = 0;
    let mut spike_neg: i16 = 0;
    *out_of_bound = 0;

    let mut en1 = l_deposit_l(0);
    for i in 0..lu {
        let x = abs_s(ptr(i));

        if sub(x, max) > 0 {
            max = x;
            spike = i as i16;
        }
        en1 = l_mac0(en1, ptr(i), ptr(i)); // Q0
    }

    let at_spike = ptr(spike as usize);
    if at_spike > 0 {
        spike_pos = spike;
        // search for neg spike around the pos spike
        let mut j = spike - 10;
        while j < spike + 10 {
            let k = (j + l) % l;

            if sub(ptr(k as usize), neg_max) < 0 {
                neg_max = ptr(k as usize);
                spike_neg = k;
            }
            j += 1;
        }
    } else if at_spike < 0 {
        spike_neg = spike;
        // search for pos spike around the neg spike
        let mut j = spike - 10;
        while j < spike + 10 {
            let k = (j + l) % l;

            if sub(ptr(k as usize), pos_max) > 0 {
                pos_max = ptr(k as usize);
                spike_pos = k;
            }
            j += 1;
        }
    }

    if sub(l - 1 - spike_pos.max(spike_neg), 2) <= 0 || sub(spike_pos.min(spike_neg), 2) <= 0 {
        *out_of_bound = 1;
        return spike_near_edge;
    }

    let mut tmp = l_mult(CUTFREE_REL_RANGE_Q2, l).max(CUTFREE_ABS_RANGE_Q3) as i16; // Q3

    if tmp > 0 {
        tmp = add(tmp, 4); // Q3
    } else {
        tmp = sub(tmp, 4); // Q3
    }
    let range = shr(tmp, 3); // Q0

    if sub(spike, range) < 0 || sub(add(spike, range), l) >= 0 {
        // need to grab from one lag before
        // ensure that there is no array bound read
        if sub(sub(L_FRAME, l), l) < 0 {
            *out_of_bound = 1;
            return spike_near_edge;
        }
        spike_near_edge = 1;
    }

    // `ptr` moved one lag back for the part grabbed from before
    let before = ptr;
    let from_before = |i: usize| {
        (start + i)
            .checked_sub(lu)
            .and_then(|index| inp.get(index))
            .copied()
            .unwrap_or(0)
    };
    let mut i: usize;
    if sub(spike, range) < 0 {
        let tmp = add(l, sub(spike, range));
        i = 0;
        while i < tmp.max(0) as usize && i < lu {
            out[i] = before(i);
            i += 1;
        }
        // Grab Remaining From One Lag Before
        while i < lu {
            out[i] = from_before(i);
            i += 1;
        }
    } else if sub(add(spike, range), l) >= 0 {
        let tmp = sub(spike, range);
        i = 0;
        while i < tmp.max(0) as usize && i < lu {
            out[i] = before(i);
            i += 1;
        }
        // Grab Remaining From One Lag Before
        // IF (ptr-l+i>=in)
        if (frame as i32) - 2 * i32::from(l) + i as i32 >= 0 {
            while i < lu {
                out[i] = from_before(i);
                i += 1;
            }
        } else {
            while i < lu {
                out[i] = before(i);
                i += 1;
            }
        }
    } else {
        for (i, value) in out[..lu].iter_mut().enumerate() {
            *value = before(i);
        }
    }

    // Energy adjustment added to eliminate artifacts at the end of voicing
    let mut lacc = l_deposit_l(0);
    for &value in &out[..lu] {
        lacc = l_mac0(lacc, value, value); // Q0
    }

    if l_sub(en1, lacc) < 0 {
        let mut expa = norm_l(en1);
        let fraca = extract_h(l_shl(en1, expa));
        expa = sub(30, add(expa, qres));

        let mut expb = norm_l(lacc);
        let mut fracb = round_word(l_shl(lacc, expb));
        expb = sub(30, add(expb, qres));

        let scale1 = shr(sub(fraca, fracb), 15);
        fracb = shl(fracb, scale1);
        expb = sub(expb, scale1);

        let tmp = div_s(fracb, fraca);
        let mut exp = sub(expb, expa);

        let l_tmp = isqrt_lc(l_deposit_h(tmp), &mut exp); // Q(31-exp)
        let scale = round_word(l_tmp); // Q15

        for value in &mut out[..lu] {
            *value = mult_r(*value, scale);
        }
    }
    spike_near_edge
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::wi::get_sin_cos_tab;

    fn prototype(lag: i16, nh: i16, q: i16, fill: impl Fn(usize) -> (i16, i16)) -> DtfsStructure {
        let mut x = super::super::dtfs_new();
        x.lag = lag;
        x.nh = nh;
        x.nh_4khz = nh;
        x.q = q;
        for k in 0..=(lag / 2) as usize {
            (x.a[k], x.b[k]) = fill(k);
        }
        x
    }

    #[test]
    fn a_prototype_minus_itself_is_silent_in_its_own_q() {
        let x = prototype(40, 20, 5, |k| (100 + k as i16, -3 * k as i16));
        let difference = dtfs_sub(&x, &x);
        assert!(difference.a.iter().chain(&difference.b).all(|&v| v == 0));
        assert_eq!((difference.lag, difference.nh, difference.q), (40, 20, 5));
    }

    #[test]
    fn the_difference_is_in_the_lower_q_of_the_two() {
        let x1 = prototype(40, 20, 6, |_| (64, 32));
        let x2 = prototype(40, 20, 4, |_| (10, 6));
        // X1 has two more bits: shifted down to X2's Q
        let difference = dtfs_sub(&x1, &x2);
        assert_eq!((difference.q, difference.a[3], difference.b[3]), (4, 6, 2));
        // the other way round X2 is shifted down to X1's Q
        let difference = dtfs_sub(&x2, &x1);
        assert_eq!(
            (difference.q, difference.a[3], difference.b[3]),
            (4, -6, -2)
        );
    }

    #[test]
    fn the_p2a_energy_counts_the_dc_term_once_and_the_harmonics_halved() {
        // odd lag: harmonics 1..=10 only, (4^2 + 3^2) / 2 = 12 and the DC term 10^2
        let x = prototype(21, 10, 0, |k| {
            if k == 0 {
                (10, 0)
            } else if k == 1 {
                (4, 3)
            } else {
                (0, 0)
            }
        });
        assert_eq!(dtfs_get_engy_p2a(&x), 112);
        // even lag: the Nyquist harmonic counts whole
        let mut x = prototype(20, 10, 0, |k| if k == 0 { (10, 0) } else { (0, 0) });
        x.a[10] = 7;
        assert_eq!(dtfs_get_engy_p2a(&x), 100 + 49);
    }

    #[test]
    fn the_band_energy_sums_the_harmonics_between_the_edges() {
        // 40 samples: harmonic k is at k * 12800 / 40 = 320 k Hz
        let x = prototype(41, 20, 0, |k| (k as i16, 0));
        // 1500 Hz is above harmonic 4 (1280), below 5 (1600); 2000 Hz is harmonic 6.25 (1920 below)
        let band = dtfs_get_engy_band(&x, 1500, 2000);
        assert_eq!(band, 25 + 36);
        // the wide-band variant halves the sum
        assert_eq!(dtfs_get_engy_band_wb(&x, 1500, 2000), (25 + 36) / 2);
    }

    #[test]
    fn the_time_domain_alignment_finds_a_rotated_pulse() {
        let lag = 40_usize;
        let mut x1 = vec![0_i16; lag];
        x1[10] = 1000;
        x1[11] = 400;
        let mut x2 = vec![0_i16; lag];
        for (i, value) in x2.iter_mut().enumerate() {
            *value = x1[(i + 3) % lag];
        }
        assert_eq!(dtfs_alignment_extract_td(&x1, &x2, lag as i16), 3);
        assert_eq!(dtfs_alignment_extract_td(&x1, &x1, lag as i16), 0);
    }

    #[test]
    fn the_fine_alignment_of_a_prototype_with_itself_is_zero() {
        let x = prototype(40, 20, 4, |k| {
            (
                (1000 / (k as i16 + 1)) * (1 - 2 * (k as i16 % 2)),
                300 / (k as i16 + 1),
            )
        });
        let (mut s, mut c) = ([0_i16; 925], [0_i16; 925]);
        get_sin_cos_tab(40, &mut s, &mut c);
        assert_eq!(dtfs_alignment_fine_new(x, &x, &s, &c), 0);
    }

    #[test]
    fn the_correlation_of_a_prototype_with_itself_is_positive_and_with_its_negative_the_opposite() {
        let x = prototype(40, 20, 4, |k| (200 - 5 * k as i16, 90 - 3 * k as i16));
        let mut negative = x;
        for value in negative.a.iter_mut().chain(negative.b.iter_mut()) {
            *value = -*value;
        }
        let mut q = 0;
        let same = dtfs_freq_corr(x, &x, 100, 3700, &mut q);
        // the reference's Q bookkeeping puts the correlation of a prototype with itself at 2.0 in Q`q`
        let one = f64::from(1_i32 << q);
        assert!((f64::from(same) / one - 2.0).abs() < 0.01, "{same} Q{q}");
        let opposite = dtfs_freq_corr(x, &negative, 100, 3700, &mut q);
        // (the rounding of a negative mantissa is not the mirror image of a positive one's)
        assert!(
            i64::from(opposite + same).abs() < i64::from(same) / 1000,
            "{opposite} {same}"
        );
    }

    #[test]
    fn the_peak_to_average_ratio_of_silence_is_zero_and_leaves_the_q_alone() {
        let x = prototype(40, 20, 4, |_| (0, 0));
        let (mut pos, mut neg, mut q_pos, mut q_neg) = (7, 7, -3, -4);
        dtfs_peaktoaverage(&x, &mut pos, &mut q_pos, &mut neg, &mut q_neg);
        assert_eq!((pos, neg, q_pos, q_neg), (0, 0, -3, -4));
    }

    #[test]
    fn a_single_pulse_has_a_peak_far_above_the_average() {
        // a flat spectrum is one pulse: the positive peak is high, the negative one has no energy
        let x = prototype(40, 20, 6, |_| (400, 0));
        let (mut pos, mut neg, mut q_pos, mut q_neg) = (0, 0, 0, 0);
        dtfs_peaktoaverage(&x, &mut pos, &mut q_pos, &mut neg, &mut q_neg);
        assert!(pos > 0 && q_pos < 31, "{pos} {q_pos}");
        assert!(f64::from(pos) / f64::from(1_i32 << q_pos.min(30)) > 2.0);
    }

    fn pulse_train(lag: usize, at: usize) -> Vec<i16> {
        let mut frame = vec![0_i16; 256];
        // a pulse every `lag` samples, the last one `at` samples before the end of the frame
        let mut position = 256 - at;
        loop {
            frame[position] = 2000;
            frame[position + 1] = -900;
            if position < lag {
                break;
            }
            position -= lag;
        }
        frame
    }

    #[test]
    fn the_prototype_of_a_mid_period_pulse_is_the_last_period() {
        let frame = pulse_train(60, 28);
        let mut out = [0_i16; 256];
        let mut out_of_bound = -1;
        let near_edge = ppp_extract_pitch_period(&frame, &mut out, 60, &mut out_of_bound, 0);
        assert_eq!((near_edge, out_of_bound), (0, 0));
        assert_eq!(&out[..60], &frame[196..256]);
    }

    #[test]
    fn a_pulse_at_the_edge_of_the_period_is_taken_from_one_lag_before() {
        let frame = pulse_train(60, 52);
        let mut out = [0_i16; 256];
        let mut out_of_bound = -1;
        let near_edge = ppp_extract_pitch_period(&frame, &mut out, 60, &mut out_of_bound, 0);
        assert_eq!(out_of_bound, 0);
        assert_eq!(near_edge, 1);
    }

    #[test]
    fn silence_has_no_prototype() {
        let mut out = [0x1234_i16; 256];
        let mut out_of_bound = 0;
        ppp_extract_pitch_period(&[0; 256], &mut out, 60, &mut out_of_bound, 0);
        assert_eq!(out_of_bound, 1);
        assert!(out.iter().all(|&value| value == 0x1234));
    }

    #[test]
    fn a_period_longer_than_half_the_frame_has_no_room_to_grab_from_before() {
        // the pulse in the first 6 samples of a 160 sample period: needs one lag before the frame
        let mut frame = vec![0_i16; 256];
        frame[256 - 160 + 2] = 3000;
        frame[256 - 160 + 3] = -2000;
        let mut out = [0_i16; 256];
        let mut out_of_bound = 0;
        ppp_extract_pitch_period(&frame, &mut out, 160, &mut out_of_bound, 0);
        assert_eq!(out_of_bound, 1);
    }
}
