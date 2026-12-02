//! The encoder half of `lib_com/tcq_position_arith_fx.c`: the arithmetic encoder and the
//! position, magnitude and sign coding of the TCQ / USQ pulse bands (TS 26.445 §5.3.3.2.2), plus the
//! trellis search for the least significant bits (`TCQLSB_fx`).
//!
//! The arithmetic encoder owns the bitstream it writes ([`ArCodec::bs_inst`]); the caller clears it
//! before [`ar_encoder_start`], as `tcq_core_LR_enc_fx` does.
//!
//! The reference multiplies some `Word32` values with plain C `*` (`range * model[i]`,
//! `cum * MAX_AR_FREQ`): those wrap (the reference is built with `-fwrapv`) and are
//! `wrapping_mul` here.
//!
//! `Overflow`: nothing here reads it. `tcq_core_LR_enc_fx` (the caller) does not read it either.

#![allow(clippy::needless_range_loop, clippy::explicit_counter_loop)]

use super::{
    ar_div, ar_make_model, uniform_position_entry, ArCodec, Bitstream, POSITION_MODEL_LEN,
};
use crate::evs::basop::{mult_32_16, mult_32_32};
use crate::evs::cnst::{
    AR_FIRST, AR_HALF, AR_THIRD, MAX_16, MAX_32, MAX_AR_FREQ, MAX_PULSES, TCQ_AMP, TCQ_LSB_SIZE,
};
use crate::evs::com::math_op::pow2;
use crate::evs::rom::{
    DDEC_FX, DENC_LSB_FX, DQNT_LSB_FX, STEP_LSB_FX, TABLE_LOGCUM_FX, UNIFORM_MODEL_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_shl, l_shr, l_sub,
    mult, negate, norm_l, norm_s, round_word, shl, sub,
};
use crate::itu::stl2009::{div_l, l_lshr};

use super::quantize;

/// `table_logcum_fx[index]`; an index outside the table (a hostile band geometry the encoder never
/// produces) reads 0 instead of past the array.
fn logcum(index: i32) -> i32 {
    usize::try_from(index)
        .ok()
        .and_then(|i| TABLE_LOGCUM_FX.get(i))
        .copied()
        .unwrap_or(0)
}

/// `bitstream_save_bit`: append `bit` (0 or 1) at the current position.
///
/// A write beyond the buffer (the reference would corrupt its stack) is dropped; a budget of at most
/// `MAX_SIZEBUF_PBITSTREAM` bytes never reaches it.
pub fn bitstream_save_bit(bs: &mut Bitstream, bit: i32) {
    let slot = usize::try_from(bs.num_byte)
        .ok()
        .and_then(|index| bs.buf.get_mut(index));
    if let Some(byte) = slot {
        // cur = (UWord8)(cur | L_shl(bit, curPos))
        *byte = (i32::from(*byte) | l_shl(bit, bs.cur_pos)) as u8;
    }
    bs.cur_pos = sub(bs.cur_pos, 1);
    bs.numbits = l_add(bs.numbits, 1);

    if bs.cur_pos < 0 {
        bs.cur_pos = 7;
        bs.num_byte = l_add(bs.num_byte, 1);
    }
}

/// `transmission_bits`: emit `bit` and the bits that were waiting on it (inverted), within
/// `max_bits`.
pub fn transmission_bits(ar_inst: &mut ArCodec, bit: i32) {
    bitstream_save_bit(&mut ar_inst.bs_inst, bit);
    ar_inst.num_bits = l_add(ar_inst.num_bits, 1);
    let bit = i32::from(bit == 0);

    while ar_inst.bits_to_follow > 0 && ar_inst.num_bits < ar_inst.max_bits {
        bitstream_save_bit(&mut ar_inst.bs_inst, bit);
        ar_inst.num_bits = l_add(ar_inst.num_bits, 1);
        ar_inst.bits_to_follow -= 1;
    }
}

/// `ar_encoder_start_fx`: reset the coder to the full interval with a budget of `max_bits`.
pub fn ar_encoder_start(ar_inst: &mut ArCodec, max_bits: i32) {
    ar_inst.low = l_deposit_l(0);
    ar_inst.high = crate::evs::cnst::AR_TOP;
    ar_inst.bits_to_follow = 0;

    ar_inst.num_bits = l_deposit_l(0);
    ar_inst.max_bits = max_bits;
}

/// `ar_encode_fx`: encode `symbol` with the cumulative-frequency `model`.
pub fn ar_encode(ar_inst: &mut ArCodec, model: &[i16], symbol: i32) {
    let mut high = l_add(ar_inst.high, 0);
    let mut low = l_add(ar_inst.low, 0);

    let symbol = l_add(symbol, 1);
    let range = l_add(l_sub(high, low), 1);

    // `symbol` is at most `len + 1` of a model of `len + 1` entries.
    let model_at = |index: i32| {
        usize::try_from(index)
            .ok()
            .and_then(|i| model.get(i))
            .copied()
    };
    let upper = i32::from(model_at(symbol - 1).unwrap_or(0));
    let lower = i32::from(model_at(symbol).unwrap_or(0));
    let total = i32::from(model_at(0).unwrap_or(0));
    high = l_sub(l_add(low, ar_div(range.wrapping_mul(upper), total)), 1);
    low = l_add(low, ar_div(range.wrapping_mul(lower), total));

    loop {
        if l_sub(high, AR_HALF) < 0 {
            transmission_bits(ar_inst, 0);
        } else if l_sub(low, AR_HALF) >= 0 {
            transmission_bits(ar_inst, 1);

            low = l_sub(low, AR_HALF);
            high = l_sub(high, AR_HALF);
        } else if l_sub(low, i32::from(AR_FIRST)) >= 0 && l_sub(high, AR_THIRD) < 0 {
            ar_inst.bits_to_follow += 1;

            low = l_sub(low, i32::from(AR_FIRST));
            high = l_sub(high, i32::from(AR_FIRST));
        } else {
            break;
        }

        low = l_shl(low, 1);
        high = l_add(l_shl(high, 1), 1);
    }

    ar_inst.high = high;
    ar_inst.low = low;
}

/// `ar_encode_uniform_fx`: the `bits` low bits of `data`, least significant first, each with the
/// uniform binary model.
pub fn ar_encode_uniform(ar_inst: &mut ArCodec, data: u32, bits: i32) {
    let mut data = data;
    for _ in 0..bits {
        ar_encode(ar_inst, &UNIFORM_MODEL_FX, (data & 0x1) as i32);
        data = l_lshr(data as i32, 1) as u32;
    }
}

/// `ar_encoder_done_fx`: flush the coder.
pub fn ar_encoder_done(ar_inst: &mut ArCodec) {
    ar_inst.bits_to_follow += 1;
    let bit = i32::from(ar_inst.low >= i32::from(AR_FIRST));
    transmission_bits(ar_inst, bit);
}

/// `RestoreTCQ_fx`: in a band with more than one pulse and a magnitude above 5 (the band is scaled
/// by 5), replace the nonzero magnitudes by the refined ones from `mbuffer`.
pub fn restore_tcq(magn: &mut [i16], size: i16, bcount: &mut i16, mbuffer: &[i16]) {
    let mut nzpos: i16 = 0;
    let mut flag_g1 = false;
    let size = size.max(0) as usize;

    for &value in &magn[..size] {
        if value != 0 {
            nzpos = add(nzpos, 1);
            if sub(abs_s(value), 5) > 0 {
                flag_g1 = true;
            }
        }
    }

    if sub(nzpos, 1) > 0 {
        for value in &mut magn[..size] {
            if !flag_g1 || sub(*bcount, 2 * TCQ_AMP) >= 0 {
                break;
            }
            if abs_s(*value) > 0 {
                // `*bcount` < 2·TCQ_AMP here.
                *value = mbuffer[*bcount as usize];
                *bcount = add(*bcount, 1);
            }
        }
    }
}

/// `InitLSBTCQ_fx`
pub fn init_lsb_tcq(bcount: &mut i16) {
    *bcount = 0;
}

/// `SaveTCQdata_fx`: write the `bcount` binary trellis-path symbols of `dpath`.
pub fn save_tcq_data(ar_inst: &mut ArCodec, dpath: &[i16], bcount: i16) {
    for &symbol in &dpath[..bcount.max(0) as usize] {
        ar_encode_uniform(ar_inst, u32::from(symbol as u16), 1);
    }
}

/// `encode_position_ari_fx`: the number of nonzero positions and their placement of one band by
/// arithmetic coding. Returns the estimated bits (Q16) and adds them to `est_bits_frame`.
pub fn encode_position_ari(
    parenc: &mut ArCodec,
    quants: &[i16],
    size: i16,
    est_bits_frame: &mut i32,
) -> i32 {
    let mut nz: i16 = 0;
    let mut pulses: i16 = 0;
    let mut prob = [0i16; POSITION_MODEL_LEN];
    let mut model_num_nz = [0i16; POSITION_MODEL_LEN];
    let fxone: i32 = 32768;
    let fxp1: i32 = 512 * 32768;

    for &quant in &quants[..size.max(0) as usize] {
        pulses = add(pulses, abs_s(quant));
        if quant != 0 {
            nz = add(nz, 1);
        }
    }

    let (size32, nz32, pulses32) = (i32::from(size), i32::from(nz), i32::from(pulses));
    let btcq = super::get_bits_from_pulses(pulses, size);
    // Estimate TCQ bits
    let mut bits = l_sub(
        logcum(size32 + 1),
        l_add(logcum(nz32 + 1), logcum(size32 - nz32 + 1)),
    );
    bits = l_add(
        bits,
        l_sub(
            btcq,
            l_sub(
                logcum(size32 + 1),
                l_add(logcum(nz32 + 1), logcum(size32 - nz32 + 1)),
            ),
        ),
    );
    bits = l_sub(
        bits,
        l_sub(
            logcum(pulses32),
            l_add(logcum(nz32), logcum(pulses32 - (nz32 - 1))),
        ),
    );
    bits = l_sub(bits, nz32);
    *est_bits_frame = l_add(*est_bits_frame, bits);

    // calculate the #nz probability
    let tmp = pulses.min(size);
    for i in 0..tmp.max(0) {
        let i32_ = i32::from(i);
        let mut pnzp = l_sub(l_deposit_h(add(i, 1)), btcq);
        pnzp = l_add(
            pnzp,
            l_add(
                l_sub(
                    logcum(size32 + 1),
                    l_add(logcum(i32_ + 2), logcum(size32 - i32_)),
                ),
                l_sub(
                    logcum(pulses32),
                    l_add(logcum(i32_ + 1), logcum(pulses32 - i32_)),
                ),
            ),
        );
        pnzp = l_add(pnzp, 917_498); // 16
        let slot = &mut prob[i as usize];
        if l_sub(pnzp, 0) > 0 {
            let integer = extract_h(pnzp);
            let frac = extract_l(l_shr(l_sub(pnzp, l_deposit_h(integer)), 1)); // 15
            *slot = extract_h(l_shl(pow2(integer, frac), 16)); // 0

            // zero probability will incur problems in ar_make_model()
            if *slot == 0 {
                *slot = 1;
            }
        } else {
            *slot = 1;
        }
    }

    ar_make_model(&prob, &mut model_num_nz, pulses.min(size));

    if sub(nz, 1) > 0 {
        ar_encode(parenc, &model_num_nz, i32::from(nz) - 1); // encode #nz
        let mut scp = l_add(fxp1, 0);
        let mut pos: usize = 0;
        let mut nz = nz;
        let mut i: i16 = 0;
        while i < size {
            if nz <= 0 {
                break;
            }

            let cp = if i32::from(nz) == i32::from(size) - i32::from(i) {
                l_deposit_l(0)
            } else {
                l_sub(fxone, i32::from(div_l(l_deposit_h(nz), size - i)))
            };
            scp = mult_32_16(scp, extract_l(cp));
            model_num_nz[pos + 1] = round_word(l_shl(scp, 6));

            if (model_num_nz[pos + 1] == 0 && scp > 0) || model_num_nz[pos] == model_num_nz[pos + 1]
            {
                model_num_nz[pos + 1] = 0;
                ar_encode(parenc, &model_num_nz, pos as i32);
                // i--; then the loop's i++ lands on the same band again
                scp = l_add(fxp1, 0);
                pos = 0;
                continue;
            }

            if quants[i as usize] != 0 {
                ar_encode(parenc, &model_num_nz, pos as i32);
                pos = 0;
                scp = l_add(fxp1, 0);
                nz -= 1;
            } else {
                pos += 1;
            }
            i += 1;
        }
    } else if sub(nz, 1) == 0 {
        if sub(pulses, 1) > 0 {
            ar_encode(parenc, &model_num_nz, 0); // encode #nz
        }
        let mut pos: i16 = 0;
        for i in 0..size.max(0) {
            model_num_nz[i as usize + 1] = uniform_position_entry(size, i);

            if quants[i as usize] != 0 {
                pos = i;
            }
        }
        ar_encode(parenc, &model_num_nz, i32::from(pos)); // encode pos
    }
    bits
}

/// `encode_magnitude_usq_fx`: the magnitudes of a USQ band as a binary pulse sequence. Returns the
/// estimated bits (Q16) and adds them to `est_frame_bits`.
pub fn encode_magnitude_usq(
    parenc: &mut ArCodec,
    magn: &[i16],
    size: i16,
    npulses: i16,
    nzpos: i16,
    est_frame_bits: &mut i32,
) -> i32 {
    let mut magn_position = [0i16; MAX_PULSES as usize];
    let mut model_m = [0i16; MAX_PULSES as usize + 2];
    let fxone: i32 = 32768;
    let fxp1: i32 = 512 * 32768;

    // estimate fac bits
    let bits = l_sub(
        logcum(i32::from(npulses)),
        l_add(
            logcum(i32::from(nzpos)),
            logcum(i32::from(npulses) - i32::from(nzpos) + 1),
        ),
    );
    *est_frame_bits = l_add(*est_frame_bits, bits);

    if sub(npulses, nzpos) == 0 || sub(nzpos, 1) == 0 {
        return bits;
    }
    let mut magnp = sub(npulses, 1);
    let mut magnzp = sub(nzpos, 1);

    // generate the binary sequences of magnitudes
    let mut k: usize = 0;
    for &value in &magn[..size.max(0) as usize] {
        if value != 0 {
            let tmp = sub(abs_s(value), 1);
            for _ in 0..tmp.max(0) {
                if let Some(slot) = magn_position.get_mut(k) {
                    *slot = 0;
                }
                k += 1;
            }
            if let Some(slot) = magn_position.get_mut(k) {
                *slot = 1;
            }
            k += 1;
        }
    }

    let mut scp = l_add(fxp1, 0);
    model_m[0] = MAX_AR_FREQ;
    let mut pos: usize = 0;
    let tmp = sub(npulses, 1);
    let mut i: i16 = 0;
    while i < tmp {
        if magnzp <= 0 {
            break;
        }

        let cp = if magnzp == magnp {
            l_deposit_l(0)
        } else {
            l_sub(fxone, i32::from(div_l(l_deposit_h(magnzp), magnp)))
        };
        scp = mult_32_16(scp, extract_l(cp));
        model_m[pos + 1] = round_word(l_shl(scp, 6));

        if (model_m[pos + 1] == 0 && scp > 0) || model_m[pos] == model_m[pos + 1] {
            model_m[pos + 1] = 0;

            ar_encode(parenc, &model_m, pos as i32);
            pos = 0;
            scp = l_add(fxp1, 0);
            continue;
        }

        if magn_position[i as usize] != 0 {
            ar_encode(parenc, &model_m, pos as i32);
            pos = 0;
            magnzp -= 1;
            scp = l_add(fxp1, 0);
        } else {
            pos += 1;
        }

        magnp -= 1;
        i += 1;
    }
    bits
}

/// `encode_magnitude_tcq_fx`: the magnitudes of a TCQ band, one binary decision per pulse with the
/// probabilities the trellis states allow (`savedstates`). Returns 0 and adds the estimate to
/// `est_frame_bits`.
pub fn encode_magnitude_tcq(
    parenc: &mut ArCodec,
    magn: &[i16],
    size: i16,
    npulses: i16,
    nzpos: i16,
    savedstates: &[i32],
    est_frame_bits: &mut i32,
) -> i32 {
    let mut magn_mode: [i16; 3] = [MAX_AR_FREQ, 0, 0];
    let mut leftp = npulses;
    let mut leftnz = nzpos;

    let bits = l_deposit_l(0);
    let tcq_bits = l_sub(
        logcum(i32::from(npulses)),
        l_add(
            logcum(i32::from(nzpos)),
            logcum(i32::from(npulses) - (i32::from(nzpos) - 1)),
        ),
    );
    *est_frame_bits = l_add(*est_frame_bits, tcq_bits);

    if sub(nzpos, npulses) == 0 || sub(nzpos, 1) == 0 {
        return bits;
    }

    let mut st: i32;
    for i in 0..size.max(0) as usize {
        if sub(leftnz, 1) <= 0 {
            break;
        }

        st = l_add(savedstates[i], 0);
        if magn[i] != 0 {
            for j in 0..leftp.max(0) {
                // calculate the two path probs point to next two states
                let num = sub(leftnz, 1);
                let denum = sub(leftp, add(j, 0x1));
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

                // `st` is a trellis state, 0..STATES.
                let state = (st & 7) as usize;
                let quantum1 = quantize(shl(add(j, 1), 10), DDEC_FX[state][0]);
                let quantum2 = quantize(shl(add(j, 1), 10), DDEC_FX[state][1]);

                if sub(quantum1, add(j, 1)) != 0 && sub(quantum2, add(j, 1)) != 0 {
                    prob0 = MAX_16;
                    prob1 = 0;
                }

                if sub(prob0, MAX_16) == 0 || sub(prob1, MAX_16) == 0 {
                    continue;
                }

                magn_mode[1] = mult(prob1, MAX_AR_FREQ);
                if sub(j, sub(abs_s(magn[i]), 1)) < 0 {
                    ar_encode(parenc, &magn_mode, 0);
                } else {
                    if sub(leftp, j) > leftnz {
                        ar_encode(parenc, &magn_mode, 1);
                    }
                    break;
                }
            }

            leftnz -= 1;
            leftp = sub(leftp, abs_s(magn[i]));
        }
    }

    bits
}

/// `encode_signs_fx`: one raw bit per nonzero magnitude (1 for positive). Returns `npos` bits (Q16).
pub fn encode_signs(
    parenc: &mut ArCodec,
    magn: &[i16],
    size: i16,
    npos: i16,
    est_frame_bits: &mut i32,
) -> i32 {
    *est_frame_bits = l_add(*est_frame_bits, l_deposit_h(npos));
    for &value in &magn[..size.max(0) as usize] {
        if value != 0 {
            let sign = u32::from(value > 0);
            ar_encode_uniform(parenc, sign, 1);
        }
    }

    l_deposit_h(npos)
}

/// `TCQLSB_fx`: Viterbi search of the trellis over the least significant bit corrections of the
/// first `2 * TCQ_AMP` buffered magnitudes. `dpath` receives the chosen branches and `mbuffer` the
/// refined magnitudes (x5 plus the correction) for the first `bcount` entries.
///
/// The reference always runs the trellis over all `2 * TCQ_AMP` entries, reading the buffers past
/// `bcount`; the caller zeroes them (`tcq_core_LR_enc_fx` does).
pub fn tcq_lsb(
    bcount: i16,
    abuffer: &[i32],
    mbuffer: &mut [i16],
    sbuffer: &[i32],
    dpath: &mut [i16],
) {
    const Q: i16 = 6554; // Q15
    let lsb_size = TCQ_LSB_SIZE as usize;
    let mut path = [[0i16; TCQ_LSB_SIZE as usize]; 4];
    let mut quant = [[0i16; TCQ_LSB_SIZE as usize]; 4];
    let mut dquant = [[0i16; TCQ_LSB_SIZE as usize]; 4];
    let mut qout = [0i16; TCQ_LSB_SIZE as usize];
    let mut dbuffer = [0i16; MAX_PULSES as usize];
    let mut metric = [[0i32; TCQ_LSB_SIZE as usize]; 4];
    let _ = lsb_size;

    metric[1][0] = MAX_32 >> 8;
    metric[2][0] = MAX_32 >> 8;
    metric[3][0] = MAX_32 >> 8;

    let sign_of = |value: i16, mask: i16| if value & mask != 0 { Q } else { negate(Q) };

    let mut i: usize = 0;
    while i < 2 * TCQ_AMP as usize {
        let q1 = mbuffer[i];
        let q2 = mbuffer[i + 1];

        let s1 = l_add(sbuffer[i], 0); // 12
        let s2 = l_add(sbuffer[i + 1], 0); // 12
        let mut exp1 = norm_l(s1);
        let mut exp2 = norm_l(s2);
        let s1_16 = extract_h(l_shl(s1, exp1)); // 12 + exp1 - 16
        let s2_16 = extract_h(l_shl(s2, exp2)); // 12 + exp2 - 16
        exp1 = 12 + exp1 - 16;
        exp2 = 12 + exp2 - 16;

        let a1 = l_add(abuffer[i], 0);
        let a2 = l_add(abuffer[i + 1], 0);

        let mut max_path = l_add(MAX_32, 0);

        // cycle over conditions
        for st in 0..4usize {
            let curdist1 = l_add(metric[STEP_LSB_FX[st][0] as usize][i / 2], 0);
            let curdist2 = l_add(metric[STEP_LSB_FX[st][1] as usize][i / 2], 0);

            let mut newdist = [0i32; 2];
            for (branch, slot) in newdist.iter_mut().enumerate() {
                let denc = DENC_LSB_FX[st][branch];
                let sign1 = sign_of(denc, 0x1);
                let sign2 = sign_of(denc, 0x2);
                let tmp1 = l_sub(
                    a1,
                    l_shl(
                        mult_32_16(l_add(l_shl(i32::from(q1), 15), i32::from(sign1)), s1_16),
                        sub(12 + 2, exp1),
                    ),
                ); // 12
                let tmp2 = l_sub(
                    a2,
                    l_shl(
                        mult_32_16(l_add(l_shl(i32::from(q2), 15), i32::from(sign2)), s2_16),
                        sub(12 + 2, exp2),
                    ),
                ); // 12
                *slot = l_add(mult_32_32(tmp1, tmp1), mult_32_32(tmp2, tmp2)); // -7
            }

            // decision
            let column = i / 2 + 1;
            if l_sub(l_add(curdist1, newdist[0]), l_add(curdist2, newdist[1])) < 0 {
                path[st][column] = STEP_LSB_FX[st][0];
                metric[st][column] = l_add(curdist1, newdist[0]);
                quant[st][column] = 0;
                dquant[st][column] = DQNT_LSB_FX[STEP_LSB_FX[st][0] as usize][st];
            } else {
                path[st][column] = STEP_LSB_FX[st][1];
                metric[st][column] = l_add(curdist2, newdist[1]);
                quant[st][column] = 1;
                // The reference indexes with branch 0 here as well.
                dquant[st][column] = DQNT_LSB_FX[STEP_LSB_FX[st][0] as usize][st];
            }

            if l_sub(max_path, metric[st][column]) > 0 {
                max_path = l_add(metric[st][column], 0);
            }
        }
        // Metric renormalization to prevent overflow
        for row in &mut metric {
            row[i / 2 + 1] = l_sub(row[i / 2 + 1], max_path);
        }
        i += 2;
    }

    // Find path with minimal metric
    let mut dminpos: usize = 0;
    let mut dmin = l_add(metric[dminpos][i / 2], 0);
    for st in 1..4usize {
        if l_sub(dmin, metric[st][i / 2]) > 0 {
            dmin = l_add(metric[st][i / 2], 0);
            dminpos = st;
        }
    }

    // Trace back to get output
    let mut position = dminpos;
    loop {
        qout[i / 2] = quant[position][i / 2 + 1];
        dpath[i / 2] = dquant[position][i / 2 + 1];

        // `qout` is 0 or 1.
        let denc = DENC_LSB_FX[position][(qout[i / 2] & 1) as usize];
        dbuffer[i] = if denc & 0x1 != 0 { 1 } else { -1 };
        dbuffer[i + 1] = if denc & 0x2 != 0 { 1 } else { -1 };

        position = path[position][i / 2 + 1] as usize & 3;
        if i < 2 {
            break;
        }
        i -= 2;
    }

    // add decoded sequence to quanta
    for k in 0..bcount.max(0) as usize {
        mbuffer[k] = add(add(mbuffer[k], shl(mbuffer[k], 2)), dbuffer[k]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started() -> ArCodec {
        let mut ar = ArCodec::new();
        ar.bs_inst.cur_pos = 7;
        ar_encoder_start(&mut ar, 200);
        ar
    }

    #[test]
    fn saving_bits_fills_a_byte_from_the_top() {
        let mut bs = Bitstream::new();
        bs.cur_pos = 7;
        for bit in [1, 0, 1, 1, 0, 0, 0, 1, 1] {
            bitstream_save_bit(&mut bs, bit);
        }
        assert_eq!(bs.buf[0], 0b1011_0001);
        assert_eq!(bs.buf[1], 0b1000_0000);
        assert_eq!((bs.num_byte, bs.cur_pos, bs.numbits), (1, 6, 9));
    }

    #[test]
    fn a_uniform_bit_sequence_is_flushed_in_full() {
        let mut ar = started();
        for bit in [1u32, 0, 0, 1, 1, 0, 1, 0, 1, 1, 1, 0] {
            ar_encode_uniform(&mut ar, bit, 1);
        }
        ar_encoder_done(&mut ar);
        assert!(ar.num_bits >= 12);
        assert_eq!(ar.bits_to_follow, 0);
    }

    #[test]
    fn a_band_with_one_pulse_codes_its_position_only() {
        let mut ar = started();
        let mut est = 0;
        let bits = encode_position_ari(&mut ar, &[0, 0, 3, 0], 4, &mut est);
        assert_eq!(est, bits);
        // a single nonzero position over four: two bits of position
        assert!(bits > 0);
    }

    #[test]
    fn restoring_a_band_without_large_magnitudes_changes_nothing() {
        let mut magn = [1i16, 0, -2, 0];
        let mut bcount = 0i16;
        restore_tcq(&mut magn, 4, &mut bcount, &[9; 20]);
        assert_eq!((magn, bcount), ([1, 0, -2, 0], 0));
    }

    #[test]
    fn restoring_a_band_with_a_large_magnitude_takes_the_buffer() {
        let mut magn = [7i16, 0, -2, 0];
        let mut bcount = 0i16;
        restore_tcq(&mut magn, 4, &mut bcount, &[11, 12, 13]);
        assert_eq!((magn, bcount), ([11, 0, 12, 0], 2));
    }

    #[test]
    fn the_lsb_trellis_keeps_the_scaled_magnitudes_within_one() {
        // Two buffered magnitudes: x5 plus the +-1 correction.
        let mut mbuffer = [2i16; 24];
        let abuffer = [0i32; 24];
        let sbuffer = [4096i32; 24];
        let mut dpath = [0i16; 280];
        tcq_lsb(2, &abuffer, &mut mbuffer, &sbuffer, &mut dpath);
        assert!(mbuffer[..2].iter().all(|&m| (m - 10).abs() == 1));
    }
}
