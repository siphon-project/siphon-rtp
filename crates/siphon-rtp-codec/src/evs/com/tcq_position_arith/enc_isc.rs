//! The pulse-count search of the encoder half of `lib_com/tcq_position_arith_fx.c`:
//! `GetISCScale_fx` (choose the step, the integer pulse vector and, for a TCQ band, the trellis
//! path) and its Viterbi search `TCQnew_fx` (TS 26.445 §5.3.3.2.2.2).
//!
//! `Overflow`: nothing here reads it.

#![allow(clippy::needless_range_loop, clippy::explicit_counter_loop)]

use super::{get_scale, quantize};
use crate::evs::basop::{div_32, l_extract_lc, mult_32_16};
use crate::evs::cnst::{MAX_16, MAX_32, STATES, TCQ_AMP, TCQ_MAX_BAND_SIZE};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::rom::{DDEC_FX, DENC_FX, STEP_TCQ_FX, TABLE_LOGCUM_FX};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_shl, l_shr,
    l_sub, mult, negate, norm_l, norm_s, shl, sub,
};
use crate::itu::stl2009::{div_l, l_mult0};

/// The buffers of the trellis over the least significant bits (`bcount`, `abuffer`, `mbuffer`,
/// `sbuffer` of the reference), which `GetISCScale_fx` fills with the nonzero positions of a band
/// when the band has a magnitude above 1.
pub struct LsbBuffers<'a> {
    /// `bcount`: the number of entries filled so far
    pub bcount: &'a mut i16,
    /// `abuffer`: the Q12 input values
    pub abuffer: &'a mut [i32],
    /// `mbuffer`: the magnitudes
    pub mbuffer: &'a mut [i16],
    /// `sbuffer`: the Q12 steps
    pub sbuffer: &'a mut [i32],
}

/// `table_logcum_fx[index]`, 0 outside the table.
fn logcum(index: i32) -> i32 {
    usize::try_from(index)
        .ok()
        .and_then(|i| TABLE_LOGCUM_FX.get(i))
        .copied()
        .unwrap_or(0)
}

/// `TCQnew_fx`: Viterbi search for the TCQ path through `v` (Q12) at the step `scale`. Writes the
/// signed magnitudes to `vout` and the state before each symbol to `savedstates`, and returns
/// `(pulses, nzpos)` of the path. `lasttrellislevel` receives the 1-based level of the last nonzero
/// symbol.
///
/// The reference sizes its trellis `TCQ_MAX_BAND_SIZE` and writes column `length`, so a band of
/// exactly that width would write one past the end; the extra column makes the bound hold.
pub fn tcq_new(
    v: &[i32],
    scale: i32,
    qscale: i16,
    length: i16,
    vout: &mut [i16],
    pulses: i16,
    savedstates: &mut [i32],
    lasttrellislevel: &mut i32,
    terminate: i32,
) -> (i16, i16) {
    const COLUMNS: usize = TCQ_MAX_BAND_SIZE as usize + 1;
    let states = STATES as usize;
    let mut metric = [[0i32; COLUMNS]; STATES as usize];
    let mut path = [[0i16; COLUMNS]; STATES as usize];
    let mut quant = [[0i16; COLUMNS]; STATES as usize];
    let mut pused = [[0i16; COLUMNS]; STATES as usize];

    // Initialize metric
    for row in metric.iter_mut().skip(1) {
        row[0] = MAX_32 >> 1;
    }
    for row in metric.iter_mut().skip(2) {
        row[1] = MAX_32 >> 1;
    }
    for row in metric.iter_mut().skip(4) {
        row[2] = MAX_32 >> 1;
    }

    // Viterbi for input sequence
    for i in 0..length.max(0) as usize {
        // cycle over symbols
        for st in 0..states {
            // cycle over conditions
            let from1 = STEP_TCQ_FX[st][0] as usize;
            let from2 = STEP_TCQ_FX[st][1] as usize;
            let curdist1 = l_add(metric[from1][i], 0);
            let curdist2 = l_add(metric[from2][i], 0);

            let exp = norm_l(scale);
            let mut tmp32 = l_shl(scale, exp);
            tmp32 = mult_32_16(v[i], extract_h(tmp32)); // 12 + 20 + exp - 16 - 15 + Qscale
            let exp1 = 26 - (exp - 19 + qscale);
            let exp2 = norm_l(tmp32);
            let value = if sub(exp2, exp1) >= 0 {
                extract_h(l_shl(tmp32, sub(26, add(sub(exp, 19), qscale)))) // exp -19 + Qscale, 10
            } else {
                extract_h(l_shl(tmp32, exp2))
            };

            // step 1
            let quantum1 = quantize(value, DENC_FX[st][0]);
            let mut newdist1 = sub(shl(quantum1, 10), abs_s(value)); // 10
            newdist1 = mult(newdist1, newdist1); // 5
            if sub(add(quantum1, pused[from1][i]), pulses) > 0 && terminate != 0 {
                newdist1 = MAX_16;
            }
            // step 2
            let quantum2 = quantize(value, DENC_FX[st][1]);
            let mut newdist2 = sub(shl(quantum2, 10), abs_s(value)); // 10
            newdist2 = mult(newdist2, newdist2); // 5
            if sub(add(quantum2, pused[from2][i]), pulses) > 0 && terminate != 0 {
                newdist2 = MAX_16;
            }

            // decision
            if l_sub(
                l_add(curdist1, i32::from(newdist1)),
                l_add(curdist2, i32::from(newdist2)),
            ) < 0
            {
                path[st][i + 1] = STEP_TCQ_FX[st][0];
                metric[st][i + 1] = l_add(curdist1, i32::from(newdist1));
                quant[st][i + 1] = quantize(value, DENC_FX[st][0]);
                pused[st][i + 1] = add(pused[from1][i], abs_s(quant[st][i + 1]));
            } else {
                path[st][i + 1] = STEP_TCQ_FX[st][1];
                metric[st][i + 1] = l_add(curdist2, i32::from(newdist2));
                quant[st][i + 1] = quantize(value, DENC_FX[st][1]);
                pused[st][i + 1] = add(pused[from2][i], abs_s(quant[st][i + 1]));
            }
        }
    }

    // Find path with minimal metric
    let length_us = length.max(0) as usize;
    let mut dminpos: usize = 0;
    let mut dmin = l_add(metric[dminpos][length_us], 0);
    for i in 1..states {
        if (l_sub(dmin, metric[i][length_us]) > 0 && sub(pused[i][length_us], pulses) == 0)
            || (sub(pused[dminpos][length_us], pulses) != 0
                && sub(pused[i][length_us], pulses) == 0)
        {
            dmin = l_add(metric[i][length_us], 0);
            dminpos = i;
        }
    }

    // Trace back to get output
    let mut nzpos: i16 = 0;
    let mut pulsesnum: i16 = 0;
    let mut position = dminpos;
    for i in (1..=length_us).rev() {
        vout[i - 1] = quant[position][i];
        if v[i - 1] <= 0 {
            vout[i - 1] = quant[position][i].wrapping_neg();
        }
        // A trellis state, 0..STATES.
        position = (path[position][i] as usize) & 7;
        savedstates[i - 1] = position as i32;

        // calculate output pulses number & nz
        pulsesnum = add(pulsesnum, abs_s(vout[i - 1]));
        if abs_s(vout[i - 1]) > 0 {
            if nzpos == 0 {
                *lasttrellislevel = i as i32;
            }
            nzpos = add(nzpos, 1);
        }
    }

    (pulsesnum, nzpos)
}

/// The state `GetISCScale_fx` keeps across the passes of its pulse redistribution.
struct Redistribution {
    /// `dist_fx`
    dist: [i32; TCQ_MAX_BAND_SIZE as usize],
    /// `exp_dist`
    exp_dist: [i16; TCQ_MAX_BAND_SIZE as usize],
    /// `sxy_fx`: accumulated over every pass, as in the reference
    sxy: i32,
    /// `sy2_fx`: accumulated over every pass, as in the reference
    sy2: i32,
}

/// The first quantisation of `GetISCScale_fx`: the magnitudes `magn` that spread `pulsesnum` pulses
/// proportionally over `aquants` (Q12), and their sum.
fn isc_initial_quantization(
    aquants: &mut [i32],
    quants: &[i32],
    size: usize,
    pulsesnum: i16,
    magn: &mut [i16],
) -> i16 {
    // Initial quantization
    let mut m = l_deposit_l(0);
    for i in 0..size {
        aquants[i] = l_abs(quants[i]); // Q12
        m = l_add(m, l_shr(aquants[i], 2)); // Q12 - 2
    }

    let mut t: i16 = 0;
    if m == 0 {
        for value in &mut magn[..size] {
            *value = 0;
        }
    } else {
        let exp1 = sub(norm_s(pulsesnum), 1);
        let exp2 = norm_l(m);
        let scale = div_s(shl(pulsesnum, exp1), extract_h(l_shl(m, exp2))); // 15 + exp1 - (exp2 + 12 - 16)

        let exp = 15 + exp1 - (exp2 + 12 - 16) + 2;
        for i in 0..size {
            let mut tmp32 = mult_32_16(aquants[i], scale); // 12 + exp - 15
            tmp32 = l_shl(tmp32, sub(16, 12 + exp - 15)); // 16
            magn[i] = extract_h(l_add(32768, tmp32));
            t = add(t, magn[i]);
        }
    }
    t
}

/// One pass of the pulse redistribution of `GetISCScale_fx`: move one pulse (up or down, towards
/// `pulsesnum`) to the position that costs the least distortion. Returns the new pulse total.
fn isc_redistribute_pass(
    state: &mut Redistribution,
    aquants: &[i32],
    magn: &mut [i16],
    size: usize,
    pulsesnum: i16,
    t: i16,
) -> i16 {
    const QSXY: i16 = 4;
    let mut exp: i16 = 0;
    let mut pn: i16 = 0;
    let mut pt = l_deposit_l(0);

    for i in 0..size {
        if magn[i] > 0 {
            pn = add(pn, magn[i]); // 0
            pt = l_add(pt, l_shr(aquants[i], 2)); // 12
        }
    }

    let direction: i16 = if sub(pulsesnum, t) > 0 { 1 } else { -1 };

    // new alg
    for i in 0..size {
        state.sxy = l_add(state.sxy, l_shl(mult_32_16(aquants[i], magn[i]), QSXY + 3)); // 12+0-15 +9 -> 6
        state.sy2 = l_add(state.sy2, l_mult0(magn[i], magn[i])); // 0
    }
    let mut q_temp: i16 = 32;
    for i in 0..size {
        let mut tmp16 = add(pn, direction);
        let mut tmp32 = if magn[i] > 0 {
            l_add(pt, 0)
        } else {
            l_add(pt, l_shr(aquants[i], 2))
        };

        let g;
        if tmp32 == 0 {
            g = 0;
        } else {
            let exp1 = sub(norm_l(tmp32), 1);
            let mut exp2 = norm_s(tmp16);
            tmp32 = l_shl(tmp32, exp1);
            if tmp16 == 0 {
                tmp16 = 1;
                exp2 = 16;
            } else {
                tmp16 = shl(tmp16, exp2);
            }
            g = div_s(extract_h(tmp32), tmp16); // 15 + 12 + exp1 - 16 - exp2;
            exp = 15 + 12 + exp1 - 16 - exp2 - 2;
        }

        if g == 0 {
            state.dist[i] = l_deposit_l(0);
        } else {
            let safe_exp;
            if direction > 0 {
                tmp32 = l_add(state.sxy, l_shr(aquants[i], 12 - QSXY)); // Qsxy
                let t32 = l_add(state.sy2, l_add(1, l_deposit_l(shl(magn[i], 1))));

                if sub(norm_l(t32), 15) < 0 {
                    safe_exp = sub(16, norm_l(t32));
                    tmp16 = extract_l(l_shr(t32, safe_exp));
                } else {
                    safe_exp = 0;
                    tmp16 = extract_l(t32);
                }
            } else {
                tmp32 = l_sub(state.sxy, l_shr(aquants[i], 12 - QSXY)); // Qsxy
                let t32 = l_add(state.sy2, l_sub(1, l_deposit_l(shl(magn[i], 1))));

                if sub(norm_l(t32), 15) <= 0 {
                    safe_exp = sub(16, norm_l(t32));
                    tmp16 = extract_l(l_shr(t32, safe_exp));
                } else {
                    safe_exp = 0;
                    tmp16 = extract_l(t32);
                }
            }
            tmp32 = l_shl(tmp32, 1 - safe_exp); // *2
            tmp32 = l_sub(l_shl(l_mult0(g, tmp16), sub(QSXY, exp)), tmp32); // Qsxy
            state.dist[i] = mult_32_16(tmp32, g); // Qsxy + exp - 15
            state.exp_dist[i] = add(QSXY - 15, exp);
            if sub(state.exp_dist[i], q_temp) < 0 {
                q_temp = state.exp_dist[i];
            }
        }
    }
    for i in 0..size {
        state.dist[i] = l_shr(state.dist[i], sub(state.exp_dist[i], q_temp).min(31));
    }

    // find min
    let mut pos: usize = 0;
    let mut dmin = l_add(state.dist[0], 0);
    for i in 1..size {
        if l_sub(dmin, state.dist[i]) > 0 {
            pos = i;
            dmin = l_add(state.dist[i], 0);
        }
    }
    if magn[pos] == 0 && direction < 0 {
        pos = 0;
        let mut i = 0;
        while i < size {
            if magn[i] != 0 {
                pos = i;
                break;
            }
            i += 1;
        }
        // The reference carries `i` on from the first nonzero magnitude; one exists because the
        // pulse total is above `pulsesnum >= 1`.
        dmin = l_add(state.dist[i.min(size.saturating_sub(1))], 0);
        while i < size {
            if magn[i] != 0 && l_sub(dmin, state.dist[i]) < 0 {
                pos = i;
                dmin = l_add(state.dist[i], 0);
            }
            i += 1;
        }
    }

    magn[pos] = add(magn[pos], direction);
    add(t, direction)
}

/// `GetISCScale_fx`: from the Q12 band `quants` and a budget of `bits` (Q16), choose the number of
/// pulses, their signed magnitudes `magn` (plus, for a TCQ band, the trellis path in
/// `savedstates`), the step `qscale`, and update the `surplus` of bits. `no_tcq` selects the plain
/// (USQ) quantiser. When `lsb` is given and the band has a magnitude above 1, the band is queued
/// for the trellis over the least significant bits. Returns the magnitude bits (Q16) the TCQ
/// coding takes beyond the plain one.
pub fn get_isc_scale(
    quants: &[i32],
    size: i16,
    bits: i32,
    magn: &mut [i16],
    qscale: &mut i32,
    surplus: &mut i32,
    pulses: &mut i16,
    savedstates: &mut [i32],
    no_tcq: i32,
    nzpout: &mut i16,
    lsb: Option<LsbBuffers<'_>>,
) -> i32 {
    let size_us = size.max(0) as usize;
    let mut aquants = [0i32; TCQ_MAX_BAND_SIZE as usize];
    let mut state = Redistribution {
        dist: [0; TCQ_MAX_BAND_SIZE as usize],
        exp_dist: [31; TCQ_MAX_BAND_SIZE as usize],
        sxy: 0,
        sy2: 0,
    };
    let mut magnbits: i32 = 0;

    let pulsesnum = if bits < 0 {
        // *surplus_fx += bits_fx;
        *surplus = l_add(*surplus, bits);
        0
    } else {
        get_scale(size, bits, Some(&mut *surplus))
    };
    *nzpout = 0;
    *pulses = pulsesnum;

    if pulsesnum > 0 {
        let mut t = isc_initial_quantization(&mut aquants, quants, size_us, pulsesnum, magn);

        // Pulses redistribution
        while sub(t, pulsesnum) != 0 {
            t = isc_redistribute_pass(&mut state, &aquants, magn, size_us, pulsesnum, t);
        }

        // calculate actual nz positions
        let mut actualt = l_deposit_l(0);
        let mut nzpos: i16 = 0;
        for i in 0..size_us {
            if magn[i] > 0 {
                if quants[i] < 0 {
                    magn[i] = negate(magn[i]);
                }
                actualt = l_add(actualt, l_shr(aquants[i], 2)); // 12
                nzpos = nzpos.wrapping_add(1);
            }
        }

        // calculate scale
        let mut qscale_exp: i16 = 0;
        let mut scale32;
        if actualt == 0 {
            scale32 = l_add(MAX_32, 0);
        } else {
            let exp1 = norm_l(actualt);
            let exp2 = sub(norm_l(i32::from(pulsesnum)), 1);
            let (hi, lo) = l_extract_lc(l_shl(actualt, exp1));
            scale32 = div_32(l_shl(i32::from(pulsesnum), exp2), hi, lo); // 31 + exp2 - exp1 - 12
            qscale_exp = 31 + exp2 - exp1 - 12 + 2;
        }

        *qscale = scale32;
        *nzpout = nzpos;

        if sub(nzpos, pulsesnum) != 0 && sub(nzpos, 1) > 0 && no_tcq == 0 {
            isc_tcq_refine(
                quants,
                size,
                magn,
                pulsesnum,
                &mut scale32,
                &mut qscale_exp,
                &mut magnbits,
                surplus,
                savedstates,
                nzpout,
            );
        }

        if actualt == 0 {
            scale32 = l_add(MAX_32, 0);
        } else {
            let exp1 = norm_l(actualt);
            let exp2 = sub(norm_l(i32::from(pulsesnum)), 1);
            let (hi, lo) = l_extract_lc(l_shl(actualt, exp1));
            scale32 = div_32(l_shl(i32::from(pulsesnum), exp2), hi, lo); // 31 + exp2 - exp1 - 12
        }

        if let Some(buffers) = lsb {
            if *nzpout > 1 {
                isc_queue_lsb(quants, size_us, magn, pulsesnum, actualt, buffers);
            }
        }
        *qscale = scale32;
    }

    l_shl(magnbits, 1)
}

/// The TCQ pass of `GetISCScale_fx`: run the trellis, fix the pulse count to `pulsesnum`, and
/// account the magnitude bits the trellis path costs against the plain coding (the `surplus`).
fn isc_tcq_refine(
    quants: &[i32],
    size: i16,
    magn: &mut [i16],
    pulsesnum: i16,
    scale32: &mut i32,
    qscale_exp: &mut i16,
    magnbits: &mut i32,
    surplus: &mut i32,
    savedstates: &mut [i32],
    nzpout: &mut i16,
) {
    let size_us = size.max(0) as usize;
    let mut lasttrellislevel: i32 = 0;
    let (pulsescurr, mut nzposcurr) = tcq_new(
        quants,
        *scale32,
        *qscale_exp,
        size,
        magn,
        pulsesnum,
        savedstates,
        &mut lasttrellislevel,
        1,
    );
    if sub(pulsesnum, pulsescurr) > 0 {
        if l_sub(1_952_247_030, *scale32) > 0 {
            *scale32 = l_add(*scale32, mult_32_16(*scale32, 3277));
        } else {
            let l_tmp = l_shr(*scale32, 1);
            *scale32 = l_add(l_tmp, mult_32_16(l_tmp, 3277));
            *qscale_exp = sub(*qscale_exp, 1);
        }
    }

    if sub(pulsesnum, pulsescurr) < 0 {
        *scale32 = mult_32_16(*scale32, 29491);
    }
    if sub(pulsesnum, pulsescurr) > 0 {
        let diff = sub(pulsesnum, pulsescurr);

        for i in (0..size_us).rev() {
            if abs_s(magn[i]) > 0 {
                let sign: i16 = if magn[i] > 0 { 1 } else { -1 };
                if sign > 0 {
                    magn[i] = abs_s(add(magn[i], diff));
                } else {
                    magn[i] = abs_s(add(magn[i], diff)).wrapping_neg();
                }
                break;
            }
        }
    } else if sub(pulsesnum, pulsescurr) < 0 {
        let mut diff = sub(pulsescurr, pulsesnum);

        for i in (0..size_us).rev() {
            if diff <= 0 {
                break;
            }

            if abs_s(magn[i]) > 0 {
                let sign: i16 = if magn[i] > 0 { 1 } else { -1 };
                let m_int = abs_s(magn[i]);

                if sub(diff, m_int) < 0 {
                    if sign > 0 {
                        magn[i] = sub(abs_s(magn[i]), diff);
                    } else {
                        magn[i] = sub(abs_s(magn[i]), diff).wrapping_neg();
                    }
                    break;
                }
                diff = sub(diff, m_int);
                magn[i] = 0;
                nzposcurr = sub(nzposcurr, 1);
            }
        }
    }

    let pulsescurr = pulsesnum;

    // Magnitudes coding
    let mut leftp = pulsescurr;
    let mut leftnz = nzposcurr;
    let mut trellislevel: usize = 0;

    for i in 0..size_us {
        if sub(leftnz, 1) <= 0 {
            break;
        }

        if magn[i] != 0 {
            for j in 0..leftp.max(0) {
                let num = sub(leftnz, 1);
                let denum = sub(leftp, add(j, 1));
                let (mut prob0, mut prob1);
                if sub(num, denum) >= 0 {
                    prob1 = MAX_16;
                    prob0 = 0;
                } else {
                    let exp1 = sub(norm_s(num), 1);
                    let exp2 = norm_s(denum);
                    prob1 = div_s(shl(num, exp1), shl(denum, exp2)); // 15 + exp1 - exp2
                    let exp = 15 + exp1 - exp2;
                    prob1 = shl(prob1, sub(15, exp));
                    prob0 = sub(MAX_16, prob1);
                }

                // A trellis state, 0..STATES.
                let st = (savedstates[trellislevel] & 7) as usize;
                let quantum1 = quantize(shl(add(j, 1), 10), DDEC_FX[st][0]);
                let quantum2 = quantize(shl(add(j, 1), 10), DDEC_FX[st][1]);

                if sub(quantum1, add(j, 1)) != 0 && sub(quantum2, add(j, 1)) != 0 {
                    // this magnitude is not possible so set probabilities
                    prob0 = MAX_16;
                    prob1 = 0;
                }

                let (probability, last) = if sub(j, sub(abs_s(magn[i]), 1)) < 0 {
                    (prob0, false)
                } else {
                    (prob1, true)
                };
                let exp1 = norm_s(probability);
                let tmp32 = l_deposit_h(shl(probability, exp1)); // exp1 + 15 + 16
                let tmp16 = log2_norm_lc(tmp32); // 15
                *magnbits = l_sub(
                    *magnbits,
                    l_sub(i32::from(tmp16), l_shl(i32::from(add(exp1, 1)), 15)),
                ); // 15
                if last {
                    break;
                }
            }

            leftnz -= 1;
            leftp = sub(leftp, abs_s(magn[i]));
        }

        trellislevel += 1;
    }

    // Update actual occurred surplus
    let tcqmagnbits = l_sub(
        l_sub(logcum(i32::from(pulsescurr)), logcum(i32::from(nzposcurr))),
        logcum(i32::from(pulsescurr) - (i32::from(nzposcurr) - 1)),
    );
    *surplus = l_add(*surplus, l_sub(tcqmagnbits, l_shl(*magnbits, 1)));

    *nzpout = nzposcurr;
}

/// The end of `GetISCScale_fx` for a band with several nonzero magnitudes: queue its nonzero
/// positions (value, magnitude and step) for the trellis over the least significant bits, if one
/// magnitude exceeds 1 and the queue has room.
fn isc_queue_lsb(
    quants: &[i32],
    size: usize,
    magn: &[i16],
    pulsesnum: i16,
    actualt: i32,
    buffers: LsbBuffers<'_>,
) {
    let mut flag_g1 = false;
    for &value in &magn[..size] {
        if abs_s(value) > 1 {
            flag_g1 = true;
        }
    }
    // prepare vector for TCQ
    for i in 0..size {
        if !flag_g1 || sub(*buffers.bcount, 2 * TCQ_AMP) >= 0 {
            break;
        }

        if abs_s(magn[i]) > 0 {
            // `*bcount` < 2·TCQ_AMP here.
            let slot = *buffers.bcount as usize;
            buffers.abuffer[slot] = quants[i];
            buffers.mbuffer[slot] = magn[i];
            let exp = norm_s(pulsesnum);
            let tmp16 = div_l(actualt, shl(pulsesnum, exp - 1));
            let tmp32 = l_shl(l_deposit_l(tmp16), exp);
            buffers.sbuffer[slot] = tmp32; // Q12

            *buffers.bcount += 1;
        }
    }
}
