//! The algebraic codebook search by the autocorrelation method: the same algorithm as the
//! covariance method of `enc_acelp.c`, run on the autocorrelation `Rw` of the impulse response
//! (TS 26.442 `lib_enc/enc_acelpx.c`).

use crate::evs::cnst::L_SUBFR;
use crate::evs::com::tools::{copy_scale_sig, set16};
use crate::evs::enc::acelp_enc_util::{e_acelp_build_code, e_acelp_setup_pulse_search_pos};
use crate::evs::enc::enc_acelp::{e_acelp_findcandidates, e_acelp_pulsesign};
use crate::evs::rom::types::PulseConfig;
use crate::itu::basic_ops::{
    add, extract_l, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult, l_sub, mult, mult_r, negate,
    round_word, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0, lshr, mac_r, msu_r};

const SUBFR: usize = L_SUBFR as usize;
/// `R_buf` holds `R[-63..=63]` and `R` points at its middle element.
const R_AT: usize = SUBFR - 1;

/// `E_ACELP_update_cor`: the product of the autocorrelation and the signed pulses `pos[0..nb_pulse]`
/// (2 or 4 of them) into `cor`. With `accumulate` the product is added to the `cor` already there
/// (the reference's `cor_in == cor_out`), otherwise (`cor_in == NULL`) it replaces it. `r` is the
/// autocorrelation with `r[R_AT]` the zero lag.
fn e_acelp_update_cor(
    pos: &[i16],
    nb_pulse: i16,
    sign: &[i16],
    r: &[i16],
    cor: &mut [i16],
    accumulate: bool,
) {
    if sub(nb_pulse, 2) == 0 {
        // Update product of autocorrelation and already fixed pulses with the two newly found
        // ones
        let sign_x = sign[pos[0] as usize];
        let sign_y = sign[pos[1] as usize];

        if (sign_x ^ sign_y) < 0 {
            let mut i = 1usize;
            if sign_x > 0 {
                i = 0;
            }
            // pRx = R - pos[i], pRy = R - pos[1 - i]
            let rx = R_AT - pos[i] as usize;
            let ry = R_AT - pos[1 - i] as usize;
            // different sign x and y
            for i in 0..SUBFR {
                let mut tmp = sub(r[rx + i], r[ry + i]);
                if accumulate {
                    tmp = add(tmp, cor[i]);
                }
                cor[i] = tmp;
            }
        } else {
            let rx = R_AT - pos[0] as usize;
            let ry = R_AT - pos[1] as usize;
            if sign_x > 0 {
                // sign x and y is positive
                for i in 0..SUBFR {
                    let mut tmp = add(r[rx + i], r[ry + i]);
                    if accumulate {
                        tmp = add(tmp, cor[i]);
                    }
                    cor[i] = tmp;
                }
            } else {
                // sign x and y is negative
                for i in 0..SUBFR {
                    let mut tmp = add(r[rx + i], r[ry + i]);
                    if accumulate {
                        tmp = sub(cor[i], tmp);
                    } else {
                        tmp = negate(tmp);
                    }
                    cor[i] = tmp;
                }
            }
        }
    } else if sub(nb_pulse, 4) == 0 {
        e_acelp_update_cor(pos, 2, sign, r, cor, accumulate);
        e_acelp_update_cor(&pos[2..], 2, sign, r, cor, true);
    }
    // The reference asserts "Number of pulses not supported" for any other count; the codebook
    // configurations only use 2 and 4 fixed pulses.
}

/// `E_ACELP_2pulse_searchx`: the best positions of 2 pulses (iterations: `nb_pos_ix * 16`), on
/// `track_x` and `track_y`; updates the correlation `cor` with the pulses found.
fn e_acelp_2pulse_searchx(
    nb_pos_ix: i16,
    track_x: u8,
    track_y: u8,
    r: &[i16],
    ps: &mut i16,
    alp: &mut i16,
    ix: &mut i16,
    iy: &mut i16,
    dn: &[i16],
    dn2: &[i16],
    cor: &mut [i16],
    sign: &[i16],
    sign_val_2: i16,
) {
    // eight dn2 max positions per track
    let pos_x = &dn2[(track_x as usize) << 3..];
    // save these to limit memory searches
    let ps0 = *ps;
    // alp0 = *alp + 2.0 * R[0]
    let mut alp0 = l_deposit_h(*alp); // Qalp = Q_R * Q_signval
    alp0 = l_mac(alp0, r[R_AT], sign_val_2);

    // Ensure that in the loop below s > 0 in the first iteration, the actual values do not matter.
    let mut sqk = [-1i16, 0];
    let mut alpk = [1i16, 0];
    let x = pos_x[0] as usize;
    let track_y = track_y as usize;
    let mut sgnx = sign[track_y];
    if sign[x] < 0 {
        sgnx = negate(sgnx);
    }
    if mac_r(
        l_mac(l_mac(alp0, cor[x], sign[x]), cor[track_y], sign[track_y]),
        r[R_AT + track_y - x],
        sgnx,
    ) < 0
    {
        sqk[0] = 1;
    }
    let mut ik = 0usize;

    let mut xy_save = l_mac0(l_deposit_l(track_y as i16), i16::from(track_x), L_SUBFR);

    // loop track 1
    for &x in &pos_x[..nb_pos_ix.max(0) as usize] {
        let x = x as usize;
        let sgnx = sign[x];
        // dn[x] has only nb_pos_ix positions saved
        let ps1 = add(ps0, dn[x]);
        let alp1 = l_mac(alp0, cor[x], sgnx); // Qalp = (Q_R = Q_cor) * Q_signval

        // pR = R - x, so pR[y] = R[y - x]
        for y in (track_y..SUBFR).step_by(4) {
            let ps2 = add(ps1, dn[y]);

            // alp2 = alp1 + 2.0 * sign[y] * (cor[y] + sgnx * pR[y]); the reference asserts
            // |sign[y]| == sign_val_2 and sgnx != 0
            let alp2 = l_mac(alp1, cor[y], sign[y]); // Qalp = (Q_R = Q_cor) * Q_signval
            let mut alp2_16 = 0i16;
            let r_y = r[R_AT + y - x];
            if sgnx > 0 {
                alp2_16 = mac_r(alp2, r_y, sign[y]);
            }
            if sgnx < 0 {
                alp2_16 = msu_r(alp2, r_y, sign[y]);
            }
            alpk[1 - ik] = alp2_16;

            let sq = mult_r(ps2, ps2); // (3+3)Q -> 6Q9
            sqk[1 - ik] = sq;

            // s = (alpk * sq) - (sqk * alp2)
            let s = l_msu(l_mult(alpk[ik], sq), sqk[ik], alp2_16);
            if s > 0 {
                ik = 1 - ik;
            }
            if s > 0 {
                xy_save = l_mac0(y as i32, x as i16, L_SUBFR);
            }
        }
    }
    let ps1 = extract_l(xy_save);
    let pos = [lshr(ps1, 6), ps1 & (L_SUBFR - 1)];
    // Update numerator
    *ps = add(add(ps0, dn[pos[0] as usize]), dn[pos[1] as usize]);

    // Update denominator
    *alp = alpk[ik];

    e_acelp_update_cor(&pos, 2, sign, r, cor, true);

    *ix = pos[0];
    *iy = pos[1];
}

/// `E_ACELP_1pulse_searchx`: the best position of 1 pulse, on `tracks[0]` and, when different,
/// `tracks[1]`.
fn e_acelp_1pulse_searchx(
    tracks: &[u8],
    r: &[i16],
    ps: &mut i16,
    alp: &mut i16,
    ix: &mut i16,
    dn: &[i16],
    cor: &[i16],
    sign: &[i16],
    sign_val_1: i16,
) {
    // save these to limit memory searches
    // alp0 = *alp + R[0]
    let ps0 = *ps;
    let mut alp0 = l_deposit_h(*alp);
    alp0 = l_mac(alp0, r[R_AT], sign_val_1); // Qalp = (Q_R = Q_cor) * Q_signval

    // Ensure that in the loop below s > 0 in the first iteration, the actual values do not matter.
    let mut alpk = [1i16, 0];
    let mut sqk = [-1i16, 0];
    let mut ik = 0usize;
    if mac_r(alp0, cor[tracks[0] as usize], sign[tracks[0] as usize]) < 0 {
        sqk[0] = 1;
    }

    let mut x_save = i16::from(tracks[0]);

    let mut ntracks = 1;
    if sub(i16::from(tracks[1]), i16::from(tracks[0])) != 0 {
        ntracks = 2;
    }
    for &track in &tracks[..ntracks] {
        for x in (track as usize..SUBFR).step_by(4) {
            // ps1 = ps0 + dn[x]
            let ps1 = add(ps0, dn[x]);
            // alp1 = alp0 + 2 * sign[x] * cor[x]; the reference asserts |sign[x]| == 2 sign_val_1
            let alp1 = mac_r(alp0, cor[x], sign[x]); // Qalp = (Q_R = Q_cor) * Q_signval
            alpk[1 - ik] = alp1;

            let sq = mult_r(ps1, ps1); // 6Q9
            sqk[1 - ik] = sq;

            // s = (alpk[ik] * sq) - (sqk[ik] * alp1)
            let s = l_msu(l_mult(alpk[ik], sq), sqk[ik], alp1);

            if s > 0 {
                ik = 1 - ik;
            }
            if s > 0 {
                x_save = x as i16;
            }
        }
    }

    *ps = add(ps0, dn[x_save as usize]);
    *alp = alpk[ik];
    *ix = x_save;
}

/// `E_ACELP_4tsearchx`: autocorrelation method for searching pulse positions effectively. The
/// algorithm is identical to the traditional covariance method. `rw` is the autocorrelation of the
/// impulse response, `dn` the correlation of the target with it (made positive in place), `cn` the
/// residual after long-term prediction; writes `code` (Q9) and the pulse positions `ind`.
pub fn e_acelp_4tsearchx(
    dn: &mut [i16],
    cn: &[i16],
    rw: &[i16],
    code: &mut [i16],
    config: &PulseConfig,
    ind: &mut [i16],
) {
    let mut sign = [0i16; SUBFR];
    let mut vec = [0i16; SUBFR];
    let mut cor = [0i16; SUBFR];
    let mut r_buf = [0i16; 2 * SUBFR - 1];
    let mut dn2 = [0i16; SUBFR];
    let mut codvec = [0i16; 36];
    let mut pos_max = [0i16; 4];
    let mut dn2_pos = [0i16; 8 * 4];
    let mut ipos = [0u8; 37];

    let mut alp = config.alp; // Q13 and later Q_Rw * Q_signval = Q_cor * Q_signval
    let nb_pulse = i16::from(config.nb_pulse);
    let nb_pulse_m2 = sub(nb_pulse, 2);

    // Init to avoid crash when the search does not find a solution
    for k in 0..nb_pulse.max(0) {
        codvec[k as usize] = k;
    }

    let mut scale = 0i16;
    let mut s = l_mult0(rw[0], rw[0]);
    for &value in &rw[1..SUBFR] {
        s = l_mac0(s, value, value);
    }
    if sub(nb_pulse, 9) >= 0 && l_sub(s, 0x80_0000) > 0 {
        scale = -1;
    }
    if sub(nb_pulse, 13) >= 0 && l_sub(s, 0x400_0000) > 0 {
        scale = -2;
    }
    if sub(nb_pulse, 18) >= 0 {
        if l_sub(s, 0x20_0000) > 0 {
            scale = -1;
        }
        if l_sub(s, 0x40_0000) > 0 {
            scale = -2;
        }
        if l_sub(s, 0x400_0000) > 0 {
            scale = -3;
        }
    }
    if sub(nb_pulse, 28) >= 0 && l_sub(s, 0x80_0000) > 0 {
        scale = -3;
    }
    if sub(nb_pulse, 36) >= 0 && l_sub(s, 0x400_0000) > 0 {
        scale = -4;
    }

    // Set up autocorrelation vector: R = R_buf + L_SUBFR - 1
    copy_scale_sig(rw, &mut r_buf[R_AT..], L_SUBFR, scale);
    for k in 1..SUBFR {
        r_buf[R_AT - k] = r_buf[R_AT + k];
    }

    // Sign value
    let mut sign_val_2 = 0x2000i16;
    if sub(nb_pulse, 24) >= 0 {
        sign_val_2 = shr(sign_val_2, 1);
    }
    let sign_val_1 = shr(sign_val_2, 1);

    // Find sign for each pulse position.
    e_acelp_pulsesign(
        cn, dn, &mut dn2, &mut sign, &mut vec, alp, sign_val_2, L_SUBFR,
    );

    // Select the most important 8 position per track according to dn2[].
    e_acelp_findcandidates(&mut dn2, &mut dn2_pos, &mut pos_max);

    // Deep first search: ensure that in the loop below s > 0 in the first iteration, the actual
    // values do not matter.
    let mut ps2k = -1i16;
    let mut alpk = 1i16;
    let mut ps: i16; // same format as dn[]

    // Number of iterations
    for k in 0..config.nbiter {
        e_acelp_setup_pulse_search_pos(config, k, &mut ipos);

        // index to first non-fixed position
        let pos = i16::from(config.fixedpulses);

        if config.fixedpulses == 0 {
            // 1100, 11, 1110, 1111, 2211
            ps = 0;
            alp = 0;
            set16(&mut cor, 0, L_SUBFR);
        } else {
            // 2 or 4 fixed pulses: set fixed positions
            for i in 0..pos as usize {
                ind[i] = pos_max[ipos[i] as usize];
            }

            // multiplication of autocorrelation with signed fixed pulses
            e_acelp_update_cor(
                ind,
                i16::from(config.fixedpulses),
                &sign,
                &r_buf,
                &mut cor,
                false,
            );

            // normalisation contribution of fixed part
            let mut s = l_mult0(cor[ind[0] as usize], sign[ind[0] as usize]);
            ps = dn[ind[0] as usize];
            for i in 1..pos as usize {
                s = l_mac0(s, cor[ind[i] as usize], sign[ind[i] as usize]); // Q12+Q9+1=Q6
                ps = add(ps, dn[ind[i] as usize]);
            }
            alp = round_word(s); // mac0 >> 1 sign = 2
        }

        // other stages of 2 pulses
        let mut st = 0usize;
        let mut j = pos;
        while j < nb_pulse {
            let ju = j as usize;
            if sub(nb_pulse_m2, j) >= 0 {
                // pair-wise search: all possible positions of the next 2 pulses, each pulse with
                // 16 possible positions
                let (mut ix, mut iy) = (0i16, 0i16);
                e_acelp_2pulse_searchx(
                    i16::from(config.nbpos[st]),
                    ipos[ju],
                    ipos[ju + 1],
                    &r_buf,
                    &mut ps,
                    &mut alp,
                    &mut ix,
                    &mut iy,
                    dn,
                    &dn2_pos,
                    &mut cor,
                    &sign,
                    sign_val_2,
                );
                ind[ju] = ix;
                ind[ju + 1] = iy;
            } else {
                // single pulse search
                let mut ix = 0i16;
                e_acelp_1pulse_searchx(
                    &ipos[ju..],
                    &r_buf,
                    &mut ps,
                    &mut alp,
                    &mut ix,
                    dn,
                    &cor,
                    &sign,
                    sign_val_1,
                );
                ind[ju] = ix;
            }

            st += 1;
            j += 2;
        }

        // memorise the best codevector
        // ps2 = ps * ps
        let ps2 = mult(ps, ps);

        // s = (alpk * ps2) - (ps2k * alp)
        let s = l_msu(l_mult(alpk, ps2), ps2k, alp);

        if s > 0 {
            ps2k = ps2;
            alpk = alp;
            codvec[..nb_pulse.max(0) as usize].copy_from_slice(&ind[..nb_pulse.max(0) as usize]);
        }
    }

    // Store weighted energy of code, build the codeword and index of codevector.
    e_acelp_build_code(nb_pulse, &codvec, &sign, code, ind);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn autocorrelation_of_impulse(first: i16, second: i16) -> [i16; 2 * SUBFR - 1] {
        let mut r = [0i16; 2 * SUBFR - 1];
        r[R_AT] = first;
        r[R_AT + 1] = second;
        r[R_AT - 1] = second;
        r
    }

    #[test]
    fn update_cor_of_two_equal_sign_pulses_adds_the_shifted_autocorrelations() {
        let r = autocorrelation_of_impulse(1000, 300);
        let mut sign = [0i16; SUBFR];
        sign[10] = 0x2000;
        sign[20] = 0x2000;
        let mut cor = [0i16; SUBFR];
        e_acelp_update_cor(&[10, 20], 2, &sign, &r, &mut cor, false);
        // at i = 10 the first pulse contributes R[0], at i = 20 the second does
        assert_eq!(cor[10], 1000);
        assert_eq!(cor[20], 1000);
        assert_eq!(cor[11], 300);
        assert_eq!(cor[9], 300);
        assert_eq!(cor[0], 0);
    }

    #[test]
    fn update_cor_of_two_negative_pulses_negates_and_accumulate_subtracts() {
        let r = autocorrelation_of_impulse(1000, 300);
        let mut sign = [0i16; SUBFR];
        sign[10] = -0x2000;
        sign[20] = -0x2000;
        let mut cor = [0i16; SUBFR];
        e_acelp_update_cor(&[10, 20], 2, &sign, &r, &mut cor, false);
        assert_eq!(cor[10], -1000);
        assert_eq!(cor[11], -300);
        let mut cor = [5i16; SUBFR];
        e_acelp_update_cor(&[10, 20], 2, &sign, &r, &mut cor, true);
        assert_eq!(cor[10], 5 - 1000);
    }

    #[test]
    fn update_cor_of_opposite_signs_subtracts_the_negative_pulse() {
        let r = autocorrelation_of_impulse(1000, 300);
        let mut sign = [0i16; SUBFR];
        sign[10] = 0x2000;
        sign[20] = -0x2000;
        let mut cor = [0i16; SUBFR];
        e_acelp_update_cor(&[10, 20], 2, &sign, &r, &mut cor, false);
        assert_eq!(cor[10], 1000);
        assert_eq!(cor[20], -1000);
    }

    #[test]
    fn four_pulse_update_is_two_pair_updates() {
        let r = autocorrelation_of_impulse(1000, 300);
        let mut sign = [0i16; SUBFR];
        for position in [4usize, 9, 30, 41] {
            sign[position] = 0x2000;
        }
        let mut cor4 = [0i16; SUBFR];
        e_acelp_update_cor(&[4, 9, 30, 41], 4, &sign, &r, &mut cor4, false);
        let mut cor2 = [0i16; SUBFR];
        e_acelp_update_cor(&[4, 9], 2, &sign, &r, &mut cor2, false);
        e_acelp_update_cor(&[30, 41], 2, &sign, &r, &mut cor2, true);
        assert_eq!(cor4, cor2);
        assert_eq!(cor4[30], 1000);
    }

    #[test]
    fn autocorrelation_search_finds_the_strong_pulses_of_a_20_bit_configuration() {
        let mut config = PulseConfig::zeroed();
        config.bits = 20;
        config.nbiter = 4;
        config.alp = 16384;
        config.nb_pulse = 4;
        config.fixedpulses = 0;
        config.nbpos[0] = 4;
        config.nbpos[1] = 8;
        let mut dn = [0i16; SUBFR];
        for (k, value) in [(0usize, 3000i16), (5, -2800), (10, 2600), (15, 2400)] {
            dn[k] = value;
        }
        let cn = dn;
        let mut rw = [0i16; SUBFR];
        rw[0] = 8000;
        let mut code = [0i16; SUBFR];
        let mut ind = [0i16; 68];
        e_acelp_4tsearchx(&mut dn, &cn, &rw, &mut code, &config, &mut ind);
        for (k, want) in [(0usize, 1i16), (5, -1), (10, 1), (15, 1)] {
            assert_eq!(code[k].signum(), want, "position {k}");
        }
        assert_eq!(code.iter().filter(|&&c| c != 0).count(), 4);
    }
}
