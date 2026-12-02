//! The algebraic codebook search of the 4-track, 64-position ACELP codebook and the pulse
//! indexing (TS 26.442 `lib_enc/enc_acelp.c`; TS 26.445 §5.2.3.1.5): the correlation matrices, the
//! deep-first pair-wise pulse search, and the fixed-length arithmetic coding of the pulse state.
//!
//! The functions of the file the AMR-WB IO and the EVS primary ACELP encoders reach through
//! `acelp_4t64_fx` and `inov_encode_fx` are here; the adaptive-codebook and gain-correlation
//! functions of the same C file belong to the LPD (MODE2) encoder.

mod lpd_codebook;

pub use lpd_codebook::{
    e_acelp_4t, e_acelp_adaptive_codebook, e_acelp_codebook_target_update,
    e_acelp_innovative_codebook, e_acelp_xh_corr, e_acelp_xy1_corr, e_acelp_xy2_corr, AcelpCbkCorr,
};

use crate::evs::cnst::{L_SUBFR, NB_POS_FCB_4T, NB_TRACK_FCB_4T, NPMAXPT};
use crate::evs::com::basop_util::sqrt32;
use crate::evs::com::tools::{copy_scale_sig, set16};
use crate::evs::enc::acelp_enc_util::{
    e_acelp_build_code, e_acelp_setup_pulse_search_pos, TRACKPOS_FIXED_TWO,
};
use crate::evs::enc::cod4t64::e_acelp_code43bit;
use crate::evs::rom::types::PulseConfig;
use crate::evs::rom::{HI_TO_LOW_TMPL, INDEX_LEN, INDX_FACT, LOW_LEN, LOW_MASK, PULSESTOSTATES};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_add, l_deposit_h, l_mac, l_msu, l_mult, l_shl, l_shr, mult,
    mult_r, negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{
    l_add_c, l_lshl, l_lshr, l_mac0, l_mult0, lshl, lshr, mac_r, ul_add_ns_d, ul_deposit_l,
    ul_mpy_32_32, StlFlags,
};

const SUBFR: usize = L_SUBFR as usize;
/// `_1_` of the reference (0x2000, Q12 by its own comment).
const ONE_Q12: i16 = 0x2000;

/// `TRACKPOS_FREE_ONE` of `enum TRACKPOS`.
const TRACKPOS_FREE_ONE: i8 = 4;
/// `TRACKPOS_FREE_THREE` of `enum TRACKPOS`.
const TRACKPOS_FREE_THREE: i8 = 5;

/// `E_ACELP_h_vec_corr1`: the correlations of `h` with `vec` for the best `nb_pulse` candidate
/// positions of `track` (taken from `dn2_pos`), into `cor[position / 4]`.
pub fn e_acelp_h_vec_corr1(
    h: &[i16],
    vec: &[i16],
    track: u8,
    sign: &[i16],
    rrixix: &[[i16; 16]; 4],
    cor: &mut [i16],
    dn2_pos: &[i16],
    nb_pulse: i16,
) {
    let dn2 = &dn2_pos[(track as usize) << 3..];
    let p0 = &rrixix[track as usize];

    for &dn in &dn2[..nb_pulse.max(0) as usize] {
        let start = dn as usize;
        let mut l_sum = 0i32;
        // j = dn .. L_SUBFR - 2 with the pointers p1 = h, p2 = &vec[dn]
        for (offset, j) in (start..SUBFR - 1).enumerate() {
            l_sum = l_mac(l_sum, h[offset], vec[j]);
        }
        let offset = SUBFR - 1 - start;
        let mut corr = mac_r(l_sum, h[offset], vec[SUBFR - 1]); // Q9

        // cor[dn >> 2] = sign[dn] * s + p0[dn >> 2]
        let j = shr(dn, 2) as usize;
        if sign[start] > 0 {
            corr = add(p0[j], corr);
        }
        if sign[start] < 0 {
            corr = sub(p0[j], corr);
        }

        cor[j] = corr;
    }
}

/// `E_ACELP_h_vec_corr2`: the correlations of `h` with `vec` for all 16 positions of `track`.
pub fn e_acelp_h_vec_corr2(
    h: &[i16],
    vec: &[i16],
    track: u8,
    sign: &[i16],
    rrixix: &[[i16; 16]; 4],
    cor: &mut [i16],
) {
    let p0 = &rrixix[track as usize];
    let mut p0_at = 0usize;

    let mut pos = track as usize;
    for item in cor.iter_mut().take(16) {
        let mut l_sum = 0i32;
        for (offset, j) in (pos..SUBFR - 1).enumerate() {
            l_sum = l_mac(l_sum, h[offset], vec[j]);
        }
        let offset = SUBFR - 1 - pos;
        let mut corr = mac_r(l_sum, h[offset], vec[SUBFR - 1]); // Q9

        // cor[i] = s * sign[track] + p0[i]; p0 advances only where the sign is applied (the sign
        // of a position is never zero)
        if sign[pos] > 0 {
            corr = add(p0[p0_at], corr);
            p0_at += 1;
        }
        if sign[pos] < 0 {
            corr = sub(p0[p0_at], corr);
            p0_at += 1;
        }
        *item = corr;

        pos += 4;
    }
}

/// `E_ACELP_2pulse_search`: the best positions of 2 pulses in a subframe, one on each of
/// `track_x` and `track_y`; `ps` / `alp` carry the correlation and energy of all fixed pulses in
/// and out.
pub fn e_acelp_2pulse_search(
    nb_pos_ix: i16,
    track_x: u8,
    track_y: u8,
    ps: &mut i16,
    alp: &mut i16,
    ix: &mut i16,
    iy: &mut i16,
    dn: &[i16],
    dn2: &[i16],
    cor_x: &[i16],
    cor_y: &[i16],
    rrixiy: &[[i16; 256]; 4],
) {
    // eight dn2 max positions per track
    let pos_x = &dn2[(track_x as usize) << 3..];

    // save these to limit memory searches
    let alp0 = l_deposit_h(*alp);
    let ps0 = *ps;

    let mut alpk = [1i16, 0];
    let mut sqk = [-1i16, 0];
    let x2 = shr(pos_x[0], 2) as usize;
    if mac_r(
        l_mac(l_mac(alp0, cor_x[x2], ONE_Q12), cor_y[0], ONE_Q12),
        rrixiy[track_x as usize][shl(x2 as i16, 4) as usize],
        ONE_Q12,
    ) < 0
    {
        sqk[0] = 1;
    }
    let mut ik = 0usize;
    let mut xy_save = l_mac0(i32::from(track_y), i16::from(track_x), L_SUBFR);

    // loop track 1
    for &x in &pos_x[..nb_pos_ix.max(0) as usize] {
        let x2 = shr(x, 2) as usize;
        // dn[x] has only nb_pos_ix positions saved
        let ps1 = add(ps0, dn[x as usize]);

        let alp1 = l_mac(alp0, cor_x[x2], ONE_Q12); // Q22

        let row = &rrixiy[track_x as usize][shl(x2 as i16, 4) as usize..];

        for (n, y) in (track_y as usize..SUBFR).step_by(4).enumerate() {
            let ps2 = add(ps1, dn[y]);

            let alp2 = l_mac(alp1, cor_y[n], ONE_Q12);
            let alp2_16 = mac_r(alp2, row[n], ONE_Q12); // Q6
            alpk[1 - ik] = alp2_16;

            let sq = mult(ps2, ps2);
            sqk[1 - ik] = sq;

            // s = (alpk[ik] * sq) - (sqk[ik] * alp2)
            let s = l_msu(l_mult(alpk[ik], sq), sqk[ik], alp2_16); // Q16

            if s > 0 {
                ik = 1 - ik;
            }
            if s > 0 {
                xy_save = l_mac0(y as i32, x, L_SUBFR);
            }
        }
    }

    let ps2 = extract_l(xy_save);
    *iy = ps2 & (L_SUBFR - 1);
    *ix = lshr(ps2, 6);

    // *ps = ps0 + dn[*ix] + dn[*iy]
    *ps = add(ps0, add(dn[*ix as usize], dn[*iy as usize]));

    *alp = alpk[ik];
}

/// `E_ACELP_1pulse_search`: the best position of 1 pulse in a subframe, on `tracks[0]` and, when
/// different, `tracks[1]`.
pub fn e_acelp_1pulse_search(
    tracks: &[u8],
    ps: &mut i16,
    alp: &mut i16,
    ix: &mut i16,
    dn: &[i16],
    cor_x: &[i16],
    cor_y: &[i16],
) {
    let mut x_save = 0i16;

    // save these to limit memory searches
    let alp0 = l_deposit_h(*alp);
    let ps0 = *ps;

    let mut alpk = [1i16, 0];
    let mut sqk = [-1i16, 0];
    if mac_r(alp0, cor_x[shr(i16::from(tracks[0]), 2) as usize], ONE_Q12) < 0 {
        sqk[0] = 1;
    }
    let mut ik = 0usize;

    let mut ntracks = 1;
    if sub(i16::from(tracks[1]), i16::from(tracks[0])) != 0 {
        ntracks = 2;
    }
    let mut cor = cor_x;
    for (t, &track) in tracks[..ntracks].iter().enumerate() {
        if t != 0 {
            cor = cor_y;
        }
        for x in (i16::from(track)..L_SUBFR).step_by(4) {
            let ps1 = add(ps0, dn[x as usize]);

            let alp1 = mac_r(alp0, cor[shr(x, 2) as usize], ONE_Q12); // Q6
            alpk[1 - ik] = alp1;

            let sq = mult(ps1, ps1);
            sqk[1 - ik] = sq;

            // s = (alpk * sq) - (sqk * alp1)
            let s = l_msu(l_mult(alpk[ik], sq), sqk[ik], alp1); // Q16

            if s > 0 {
                ik = 1 - ik;
            }
            if s > 0 {
                x_save = x;
            }
        }
    }
    *ps = add(ps0, dn[x_save as usize]);
    *alp = alpk[ik];
    *ix = x_save;
}

/// `E_ACELP_hh_corr`: the autocorrelation of `x` (4Q11) into `y`, `bits` bits of headroom; returns
/// the exponent of `y`.
pub fn e_acelp_hh_corr(x: &[i16], y: &mut [i16], l_subfr: i16, bits: i16) -> i16 {
    let l_subfr = l_subfr.max(1) as usize;
    let mut k = 0i16; // initialised just to avoid a compiler warning in the reference

    let mut i = 0;
    while i < l_subfr - 1 {
        let mut l_tmp = l_mult0(x[i], x[0]);
        let mut j = i + 2;
        while j < l_subfr {
            l_tmp = l_mac0(l_tmp, x[j], x[j - i]);
            j += 2;
        }
        let mut l_sum = l_shr(l_tmp, 1);

        l_tmp = l_mult0(x[i + 1], x[1]);
        j = i + 3;
        while j < l_subfr {
            l_tmp = l_mac0(l_tmp, x[j], x[j - i]);
            j += 2;
        }
        l_sum = l_add(l_sum, l_shr(l_tmp, 1));

        if i == 0 {
            k = norm_l(l_sum);
        }
        if i == 0 {
            k = sub(k, bits);
        }

        y[i] = round_word(l_shl(l_sum, k));
        i += 1;
    }

    let l_tmp = l_mult0(x[i], x[0]);
    let l_sum = l_shr(l_tmp, 1);
    y[i] = round_word(l_shl(l_sum, k));

    add(1, k)
}

/// `E_ACELP_pulsesign`: the sign of each pulse position into `sign` (and the matching lookup of
/// the signs into `vec`), `dn` made all positive, `dn2` the mix of `dn` and `cn` the candidate
/// positions are selected on. `alp` in Q13, `sign_val` the value of the signs.
pub fn e_acelp_pulsesign(
    cn: &[i16],
    dn: &mut [i16],
    dn2: &mut [i16],
    sign: &mut [i16],
    vec: &mut [i16],
    alp: i16,
    sign_val: i16,
    l_subfr: i16,
) {
    let l_subfr = l_subfr.max(1) as usize;

    // calculate energy for normalization of cn[] and dn[]
    let mut l_val = l_mac0(1, cn[0], cn[0]);
    let mut l_cor = l_mac0(1, dn[0], dn[0]);

    for i in 1..l_subfr {
        l_val = l_mac0(l_val, cn[i], cn[i]);
        l_cor = l_mac0(l_cor, dn[i], dn[i]);
    }

    let mut e_dn = 31i16;
    let mut e_cn = 31i16;

    l_val = sqrt32(l_val, &mut e_dn);
    l_cor = sqrt32(l_cor, &mut e_cn);
    let i = sub(e_dn, e_cn);
    if i < 0 {
        l_val = l_shl(l_val, i);
    }
    if i > 0 {
        l_cor = l_shr(l_cor, i);
    }

    let k_dn = round_word(l_val);
    let k_cn = round_word(l_cor);

    let k_cn = mult_r(0x2000, k_cn); // 1 in Q13
    let k_dn = mult_r(alp, k_dn); // alp in Q13

    let sign_neg = negate(sign_val);

    // signs[1..] is what ptr16 points at: ptr16[-1], ptr16[0], ptr16[1]
    let signs = [sign_neg, sign_val, sign_neg];

    for i in 0..l_subfr {
        // cor = (s * cn[i]) + (alp * dn[i])
        let mut l_cor = l_mult(cn[i], k_cn);
        l_cor = l_mac(l_cor, dn[i], k_dn);
        // shifting by 4 may overflow but improves accuracy
        let val = round_word(l_shl(l_cor, 4));

        let index = shr(val, 15); // -1 (val < 0) or 0
        sign[i] = signs[(1 + index) as usize]; // -sign_val (when ps < 0) or sign_val
        vec[i] = signs[(2 + index) as usize];

        if val < 0 {
            dn[i] = negate(dn[i]);
        }
        dn2[i] = abs_s(val); // dn2[] = mix of dn[] and cn[]
    }
}

/// `E_ACELP_findcandidates`: the 8 largest `dn2[]` positions of each track into `dn2_pos` (marking
/// them -1 in `dn2`), and the best one of each track into `pos_max`.
pub fn e_acelp_findcandidates(dn2: &mut [i16], dn2_pos: &mut [i16], pos_max: &mut [i16]) {
    for (i, best) in pos_max.iter_mut().enumerate().take(4) {
        let i8 = i << 3;
        for slot in &mut dn2_pos[i8..i8 + 8] {
            let mut ps_ptr = i;

            for j in (i + 4..SUBFR).step_by(4) {
                if sub(dn2[j], dn2[ps_ptr]) > 0 {
                    ps_ptr = j;
                }
            }

            dn2[ps_ptr] = -1; // dn2 < 0 when position is selected
            *slot = ps_ptr as i16;
        }
        *best = dn2_pos[i8];
    }
}

/// `E_ACELP_apply_sign`: `p0[n] *= psign0[4 n]` for the 16 positions of a track (Q15 rounding).
fn e_acelp_apply_sign(p0: &mut [i16], psign0: &[i16]) {
    for (n, value) in p0.iter_mut().take(16).enumerate() {
        *value = mult_r(*value, psign0[4 * n]);
    }
}

/// `E_ACELP_vec_neg`: `h_inv = -h`.
pub fn e_acelp_vec_neg(h: &[i16], h_inv: &mut [i16], l_subfr: i16) {
    for i in 0..l_subfr.max(0) as usize {
        h_inv[i] = negate(h[i]);
    }
}

/// `E_ACELP_corrmatrix`: the correlation matrices `rrixix` (energies of single pulses) and `rrixiy`
/// (correlations of pulses on neighbouring tracks), signs applied.
///
/// `rrixiy` is addressed as the flat 4 x 256 block the reference walks with pointers: the
/// diagonals of the matrix run through the rows.
pub fn e_acelp_corrmatrix(
    h: &[i16],
    sign: &[i16],
    vec: &[i16],
    rrixix: &mut [[i16; 16]; 4],
    rrixiy: &mut [[i16; 256]; 4],
) {
    // Compute rrixix[][] needed for the codebook search. Storage order: i3i3, i2i2, i1i1, i0i0.
    // The pointers start at the last position of each row and walk down.
    let mut cor = 0i32;
    let mut ptr_h1 = 0usize;
    for i in 0..16usize {
        let at = 15 - i;
        cor = l_mac(cor, h[ptr_h1], h[ptr_h1]);
        ptr_h1 += 1;
        rrixix[3][at] = round_word(l_shr(cor, 1));
        cor = l_mac(cor, h[ptr_h1], h[ptr_h1]);
        ptr_h1 += 1;
        rrixix[2][at] = round_word(l_shr(cor, 1));
        cor = l_mac(cor, h[ptr_h1], h[ptr_h1]);
        ptr_h1 += 1;
        rrixix[1][at] = round_word(l_shr(cor, 1));
        cor = l_mac(cor, h[ptr_h1], h[ptr_h1]);
        ptr_h1 += 1;
        rrixix[0][at] = round_word(l_shr(cor, 1)); // Q9
    }

    let flat = rrixiy.as_flattened_mut();
    let row = |track: isize, offset: isize| -> isize { track * 256 + offset };

    // Compute rrixiy[][] needed for the codebook search. Storage order: i2i3, i1i2, i0i1, i3i0.
    let mut pos: isize = 256 - 1;
    let mut ptr_hf = 1usize;
    for k in 0..16usize {
        let mut p3 = row(2, pos);
        let mut p2 = row(1, pos);
        let mut p1 = row(0, pos);
        let mut p0 = row(3, pos - 16);

        let mut cor = 0i32;
        let mut ptr_h1 = 0usize;
        let mut ptr_h2 = ptr_hf;

        for _ in k..16 - 1 {
            cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            flat[p3 as usize] = round_word(cor);
            cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            flat[p2 as usize] = round_word(cor);
            cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            flat[p1 as usize] = round_word(cor);
            cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            flat[p0 as usize] = round_word(cor);

            p3 -= 16 + 1;
            p2 -= 16 + 1;
            p1 -= 16 + 1;
            p0 -= 16 + 1;
        }
        cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
        ptr_h1 += 1;
        ptr_h2 += 1;
        flat[p3 as usize] = round_word(cor);
        cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
        ptr_h1 += 1;
        ptr_h2 += 1;
        flat[p2 as usize] = round_word(cor);
        cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
        flat[p1 as usize] = round_word(cor);

        pos -= 16;
        ptr_hf += 4;
    }

    // storage order --> i3i0, i2i3, i1i2, i0i1
    let mut pos: isize = 256 - 1;
    let mut ptr_hf = 3usize;
    for k in 0..16usize {
        let mut p3 = row(3, pos);
        let mut p2 = row(2, pos - 1);
        let mut p1 = row(1, pos - 1);
        let mut p0 = row(0, pos - 1);

        let mut cor = 0i32;
        let mut ptr_h1 = 0usize;
        let mut ptr_h2 = ptr_hf;
        for _ in k..16 - 1 {
            cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            flat[p3 as usize] = round_word(cor);
            cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            flat[p2 as usize] = round_word(cor);
            cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            flat[p1 as usize] = round_word(cor);
            cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            flat[p0 as usize] = round_word(cor);

            p3 -= 16 + 1;
            p2 -= 16 + 1;
            p1 -= 16 + 1;
            p0 -= 16 + 1;
        }
        cor = l_mac(cor, h[ptr_h1], h[ptr_h2]);
        flat[p3 as usize] = round_word(cor);

        pos -= 1;
        ptr_hf += 4;
    }

    // Modification of rrixiy[][] to take signs into account.
    for (block, i) in (0..SUBFR).step_by(4).enumerate() {
        let at = block * 16;

        let mut psign0 = &vec[1..];
        if sign[i] > 0 {
            psign0 = &sign[1..];
        }

        let mut psign1 = &vec[2..];
        if sign[i + 1] > 0 {
            psign1 = &sign[2..];
        }

        let mut psign2 = &vec[3..];
        if sign[i + 2] > 0 {
            psign2 = &sign[3..];
        }

        let mut psign3 = &vec[0..];
        if sign[i + 3] > 0 {
            psign3 = &sign[0..];
        }

        e_acelp_apply_sign(&mut flat[at..at + 16], psign0);
        e_acelp_apply_sign(&mut flat[256 + at..256 + at + 16], psign1);
        e_acelp_apply_sign(&mut flat[512 + at..512 + at + 16], psign2);
        e_acelp_apply_sign(&mut flat[768 + at..768 + at + 16], psign3);
    }
}

/// `E_ACELP_4tsearch`: the deep-first pulse search of the 4-track codebook with the covariance
/// matrix of the impulse response `h` (Q12). `dn` is the correlation of the target with `h` (made
/// positive in place), `cn` the residual after long-term prediction; writes the code `code` (Q9),
/// the pulse positions `ind` (`NPMAXPT` per track) and the filtered code `y` (Q12).
pub fn e_acelp_4tsearch(
    dn: &mut [i16],
    cn: &[i16],
    h_in: &[i16],
    code: &mut [i16],
    config: &PulseConfig,
    ind: &mut [i16],
    y: &mut [i16],
) {
    let mut sign = [0i16; SUBFR];
    let mut vec = [0i16; SUBFR];
    let mut cor_x = [0i16; 16];
    let mut cor_y = [0i16; 16];
    let mut h_buf = [0i16; 4 * SUBFR];
    let mut rrixix = [[0i16; 16]; 4];
    let mut rrixiy = [[0i16; 256]; 4];
    let mut dn2 = [0i16; SUBFR];
    let mut codvec = [0i16; 36];
    let mut pos_max = [0i16; 4];
    let mut dn2_pos = [0i16; 8 * 4];
    let mut ipos = [0u8; 37];

    // h = h_buf + L_SUBFR, h_inv = h_buf + 3 * L_SUBFR
    const H_AT: usize = SUBFR;
    const H_INV_AT: usize = 3 * SUBFR;

    let mut alp = config.alp; // Q13: initial value for energy of all fixed pulses
    let nb_pulse = i16::from(config.nb_pulse);
    let nb_pulse_m2 = sub(nb_pulse, 2);

    set16(&mut codvec, 0, nb_pulse);

    // Find sign for each pulse position.
    e_acelp_pulsesign(cn, dn, &mut dn2, &mut sign, &mut vec, alp, 0x7fff, L_SUBFR);

    // Select the most important 8 position per track according to dn2[].
    e_acelp_findcandidates(&mut dn2, &mut dn2_pos, &mut pos_max);

    // Compute h_inv[i].
    set16(&mut h_buf, 0, L_SUBFR);
    set16(&mut h_buf[2 * SUBFR..], 0, L_SUBFR);

    // Check the energy: if it is too high then scale to prevent an overflow
    let mut scale = 0i16;
    let mut l_tmp = 0i32;
    for &value in &h_in[..SUBFR] {
        l_tmp = l_mac(l_tmp, value, value);
    }
    let val = extract_h(l_tmp);

    if sub(val, 0x2000) > 0 {
        scale = -1;
    }
    if sub(val, 0x7000) > 0 {
        scale = -2;
    }

    copy_scale_sig(h_in, &mut h_buf[H_AT..H_AT + SUBFR], L_SUBFR, scale);

    {
        let (low, high) = h_buf.split_at_mut(H_INV_AT);
        e_acelp_vec_neg(&low[H_AT..H_AT + SUBFR], high, L_SUBFR);
    }

    // Compute correlation matrices needed for the codebook search.
    e_acelp_corrmatrix(
        &h_buf[H_AT..H_AT + SUBFR],
        &sign,
        &vec,
        &mut rrixix,
        &mut rrixiy,
    );

    // Deep first search:
    // 20 bits (4p): 4 iter x ((4x16)+(8x16)) = 768 tests ... 88 bits (24p): see cod4t64
    let mut psk = -1i16;
    let mut alpk = 1i16;
    let mut ps: i16;

    // Number of iterations
    for k in 0..config.nbiter {
        e_acelp_setup_pulse_search_pos(config, k, &mut ipos);

        // format of alp changes to Q(15-ALP2_E)

        let pos = i16::from(config.fixedpulses);

        if config.fixedpulses == 0 {
            // 1100, 11, 1110, 1111, 2211
            ps = 0;
            alp = 0;
            set16(&mut vec, 0, L_SUBFR);
        } else if sub(i16::from(config.fixedpulses), 2) == 0 {
            // 2222 and 3322: first stage, fix 2 pulses
            ind[0] = pos_max[ipos[0] as usize];
            ind[1] = pos_max[ipos[1] as usize];
            ps = add(dn[ind[0] as usize], dn[ind[1] as usize]);

            // alp = rrixix[ipos[0]][ind[0] >> 2] + rrixix[ipos[1]][ind[1] >> 2] +
            //       rrixiy[ipos[0]][((ind[0] >> 2) << 4) + (ind[1] >> 2)]
            let i = shr(ind[0], 2);
            let j = shr(ind[1], 2);
            let l = add(shl(i, 4), j);
            let mut s = l_mult(rrixix[ipos[0] as usize][i as usize], ONE_Q12); // Q9+Q12+1
            s = l_mac(s, rrixix[ipos[1] as usize][j as usize], ONE_Q12);
            alp = mac_r(s, rrixiy[ipos[0] as usize][l as usize], ONE_Q12);

            let mut p0 = H_AT as isize - isize::from(ind[0]);
            if sign[ind[0] as usize] < 0 {
                p0 = H_INV_AT as isize - isize::from(ind[0]);
            }

            let mut p1 = H_AT as isize - isize::from(ind[1]);
            if sign[ind[1] as usize] < 0 {
                p1 = H_INV_AT as isize - isize::from(ind[1]);
            }

            for (i, item) in vec.iter_mut().enumerate() {
                *item = add(h_buf[p0 as usize + i], h_buf[p1 as usize + i]);
            }
        } else {
            // 3333 and above: first stage, fix 4 pulses
            for n in 0..4 {
                ind[n] = pos_max[ipos[n] as usize];
            }

            // ps = dn[ind[0]] + dn[ind[1]] + dn[ind[2]] + dn[ind[3]]
            ps = add(
                add(
                    add(dn[ind[0] as usize], dn[ind[1] as usize]),
                    dn[ind[2] as usize],
                ),
                dn[ind[3] as usize],
            );

            let mut starts = [0isize; 4];
            for n in 0..4 {
                starts[n] = H_AT as isize - isize::from(ind[n]);
                if sign[ind[n] as usize] < 0 {
                    starts[n] = H_INV_AT as isize - isize::from(ind[n]);
                }
            }

            for (i, item) in vec.iter_mut().enumerate() {
                *item = add(
                    add(
                        add(h_buf[starts[0] as usize + i], h_buf[starts[1] as usize + i]),
                        h_buf[starts[2] as usize + i],
                    ),
                    h_buf[starts[3] as usize + i],
                );
            }

            let mut l_tmp = l_mult(vec[0], vec[0]);
            for &value in &vec[1..] {
                l_tmp = l_mac(l_tmp, value, value);
            }

            alp = round_word(l_shr(l_tmp, 3));
            // alp *= 0.5
        }

        // other stages of 2 pulses
        let mut st = 0usize;
        let mut j = pos;
        while j < nb_pulse {
            let ju = j as usize;
            if sub(nb_pulse_m2, j) >= 0 {
                // pair-wise search: correlation of all possible positions of the next 2 pulses
                // with previous fixed pulses; each pulse can have 16 possible positions.
                e_acelp_h_vec_corr1(
                    &h_buf[H_AT..H_AT + SUBFR],
                    &vec,
                    ipos[ju],
                    &sign,
                    &rrixix,
                    &mut cor_x,
                    &dn2_pos,
                    i16::from(config.nbpos[st]),
                );

                e_acelp_h_vec_corr2(
                    &h_buf[H_AT..H_AT + SUBFR],
                    &vec,
                    ipos[ju + 1],
                    &sign,
                    &rrixix,
                    &mut cor_y,
                );

                // Find best positions of 2 pulses.
                let (mut ix, mut iy) = (0i16, 0i16);
                e_acelp_2pulse_search(
                    i16::from(config.nbpos[st]),
                    ipos[ju],
                    ipos[ju + 1],
                    &mut ps,
                    &mut alp,
                    &mut ix,
                    &mut iy,
                    dn,
                    &dn2_pos,
                    &cor_x,
                    &cor_y,
                    &rrixiy,
                );
                ind[ju] = ix;
                ind[ju + 1] = iy;
            } else {
                // single pulse search
                e_acelp_h_vec_corr2(
                    &h_buf[H_AT..H_AT + SUBFR],
                    &vec,
                    ipos[ju],
                    &sign,
                    &rrixix,
                    &mut cor_x,
                );

                e_acelp_h_vec_corr2(
                    &h_buf[H_AT..H_AT + SUBFR],
                    &vec,
                    ipos[ju + 1],
                    &sign,
                    &rrixix,
                    &mut cor_y,
                );

                let mut ix = 0i16;
                e_acelp_1pulse_search(&ipos[ju..], &mut ps, &mut alp, &mut ix, dn, &cor_x, &cor_y);
                ind[ju] = ix;
            }

            if 0 < sub(nb_pulse_m2, j) {
                let mut p0 = H_AT as isize - isize::from(ind[ju]);
                if sign[ind[ju] as usize] < 0 {
                    p0 = H_INV_AT as isize - isize::from(ind[ju]);
                }

                let mut p1 = H_AT as isize - isize::from(ind[ju + 1]);
                if sign[ind[ju + 1] as usize] < 0 {
                    p1 = H_INV_AT as isize - isize::from(ind[ju + 1]);
                }

                for (i, item) in vec.iter_mut().enumerate() {
                    let tmp = add(h_buf[p0 as usize + i], h_buf[p1 as usize + i]);
                    *item = add(*item, tmp); // can saturate here
                }
            }
            st += 1;
            j += 2;
        }

        // memorise the best codevector

        // ps = ps * ps
        ps = mult(ps, ps);
        // s = (alpk * ps) - (psk * alp)   Q9+Q6+1=Q16
        let mut s = l_msu(l_mult(alpk, ps), psk, alp);

        if psk < 0 {
            s = 1;
        }
        if s > 0 {
            psk = ps;
            alpk = alp;
            codvec[..nb_pulse.max(0) as usize].copy_from_slice(&ind[..nb_pulse.max(0) as usize]);
        }
    }

    // Build the codeword, the filtered codeword and index of codevector, as well as store
    // weighted correlations.
    e_acelp_build_code(nb_pulse, &codvec, &sign, code, ind);

    set16(y, 0, L_SUBFR);
    for &i in &codvec[..nb_pulse.max(0) as usize] {
        let mut p0 = H_INV_AT as isize - isize::from(i);
        if sign[i as usize] > 0 {
            p0 -= 2 * SUBFR as isize;
        }
        for (n, item) in y[..SUBFR].iter_mut().enumerate() {
            *item = add(*item, h_buf[p0 as usize + n]);
        }
    }
}

/// `E_ACELP_indexing_shift`: shift the 16-bit words of `src` left by `shift_bits` into `dst`,
/// carrying the top bits of each word into the next and `lsb_bits` into the lowest.
fn e_acelp_indexing_shift(
    wordcnt: i16,
    shift_bits: i16,
    lsb_bits: u16,
    src: &[u16],
    dst: &mut [u16],
) {
    let right_shift = sub(16, shift_bits);

    let mut i = sub(wordcnt, 1);
    while i > 0 {
        let at = i as usize;
        dst[at] = (lshl(src[at] as i16, shift_bits) | lshr(src[at - 1] as i16, right_shift)) as u16;
        i -= 1;
    }
    dst[0] = (lshl(src[0] as i16, shift_bits) | lsb_bits as i16) as u16;
}

/// `MAX_IDX_LEN`: the most 16-bit words the reference holds of an index (`idx[9]`).
const MAX_IDX_LEN: usize = 9;

/// `E_ACELP_indexing`: the fixed-length index of the pulses of `code` for `config.bits` bits, as
/// 16-bit words in `prm` (`ceil(bits / 16)` of them). `num_tracks` is `NB_TRACK_FCB_4T`. Returns
/// the number of bits saved by the 43-bit joint coding. `flags` carries the STL `Carry` the
/// arithmetic coding of the tracks accumulates through.
pub fn e_acelp_indexing(
    code: &[i16],
    config: &PulseConfig,
    num_tracks: i16,
    prm: &mut [u16],
    flags: &mut StlFlags,
) -> i16 {
    let mut p = [0i16; NB_TRACK_FCB_4T as usize];
    let mut s = [0u32; NB_TRACK_FCB_4T as usize];
    let mut n = [0u32; NB_TRACK_FCB_4T as usize];
    let mut idx = [0u16; MAX_IDX_LEN];
    let mut saved_bits = 0i16;

    // Code state of pulses of all tracks
    let wordcnt = shr(add(config.bits, 15), 4); // ceil(bits / 16)

    for word in &mut idx[..(wordcnt.max(0) as usize).min(MAX_IDX_LEN)] {
        *word = 0;
    }

    if sub(config.bits, 43) == 0 {
        // EVS pulse indexing
        saved_bits = e_acelp_code43bit(code, &mut s, &mut p, &mut idx);
    } else {
        for track in 0..num_tracks.max(0) as usize {
            // Code track of length 2^4 where step between tracks is 4.
            e_acelp_codearithp(
                &code[track..],
                &mut n[track],
                &mut s[track],
                &mut p[track],
                flags,
            );
        }
        fcb_pulse_track_joint(&mut idx, wordcnt, &mut s, &p, num_tracks);
    }

    // check if we need to code track positions
    let mut track = 0i16;
    let mut shift_bits = 0i16;
    match config.codetrackpos {
        TRACKPOS_FIXED_TWO => {
            // Code position of consecutive tracks with single extra pulses: find track with one
            // pulse less.
            if sub(p[0], p[1]) != 0 {
                // Either 0110 or 1001
                track = 1;
            }
            if sub(p[3], p[1]) > 0 {
                track = add(track, 2);
            }
            shift_bits = 2;
        }
        TRACKPOS_FREE_THREE => {
            // Code position of track with one pulse less than others
            if sub(p[1], p[0]) < 0 {
                track = 1;
            }
            if sub(p[2], p[0]) < 0 {
                track = 2;
            }
            if sub(p[3], p[0]) < 0 {
                track = 3;
            }
            shift_bits = 2;
        }
        TRACKPOS_FREE_ONE => {
            // Code position of track with one pulse more than others
            if sub(p[1], p[0]) > 0 {
                track = 1;
            }
            if sub(p[2], p[0]) > 0 {
                track = 2;
            }
            if sub(p[3], p[0]) > 0 {
                track = 3;
            }
            shift_bits = 2;
        }
        // TRACKPOS_FIXED_EVEN, TRACKPOS_FIXED_FIRST: the position of the tracks is not coded. The
        // reference prints "Codebook mode not implemented." for any other mode, which no
        // configuration of `PulseConfTable` names.
        _ => {}
    }

    e_acelp_indexing_shift(wordcnt, shift_bits, track as u16, &idx, prm);

    saved_bits
}

/// `E_ACELP_codearithp`: fixed bit-length arithmetic coding of the pulses on the track of `v`
/// (every fourth sample): the encoded state `ps`, the range of possible states `n` (`0..n-1`) and
/// the number of pulses found `p`. `flags` is the STL `Carry` the unsigned accumulation uses.
pub fn e_acelp_codearithp(v: &[i16], n: &mut u32, ps: &mut u32, p: &mut i16, flags: &mut StlFlags) {
    let mut pos = [0i16; NPMAXPT as usize];

    // Collect different pulse positions to pos[], number of them to posno
    let mut posno = 0i16;
    let mut t = 0i16;
    for k in (0..SUBFR).step_by(4) {
        if v[k] != 0 {
            pos[posno as usize] = t;
            posno += 1;
        }
        t = add(t, 1);
        if sub(posno, NPMAXPT) >= 0 {
            break;
        }
    }

    // Iterate over the different pulse positions
    let mut s: u32 = 0;
    let mut t = 0i16;
    let mut nb_pulse = 0i16;
    // The state of a position the reference reads past the table (a pulse count the codebooks
    // never reach) is read as zero.
    let state = |position: i16, t: i16| -> i32 {
        PULSESTOSTATES
            .get(position as usize)
            .and_then(|row| row.get(t as usize))
            .copied()
            .unwrap_or(0)
    };
    for k in 0..posno as usize {
        let sign = shr(v[shl(pos[k], 2) as usize], 9); // sign with multiplicity
        let m = abs_s(sign); // multiplicity
        nb_pulse = add(nb_pulse, m);
        // Code m-1 pulses
        for _ in 1..m {
            flags.carry = false;
            s = l_add_c(s as i32, state(pos[k], t), flags) as u32;
            t = add(t, 1);
            if sub(t, NPMAXPT) >= 0 {
                break;
            }
        }

        // Code sign. L_add_c is used since the work is on unsigned values; the carry is cleared.
        flags.carry = false;
        s = l_lshl(s as i32, 1) as u32;
        if sign < 0 {
            s = l_add_c(s as i32, 1, flags) as u32;
        }

        // Code last pulse
        flags.carry = false;
        s = l_add_c(s as i32, state(pos[k], t), flags) as u32;
        t = add(t, 1);
    }

    *ps = s;
    *n = 0;
    if nb_pulse != 0 {
        *n = state(NB_POS_FCB_4T, nb_pulse - 1) as u32;
    }

    *p = nb_pulse;
}

/// `fcb_pulse_track_joint`: joint coding of the states of the 4 tracks (`index_n`, which it
/// rewrites) with `pulse_num` pulses each into the 16-bit words `idxs`, `wordcnt` of them.
pub fn fcb_pulse_track_joint(
    idxs: &mut [u16],
    wordcnt: i16,
    index_n: &mut [u32],
    pulse_num: &[i16],
    track_num: i16,
) {
    let mut hi_to_low = [0i16; 10];
    hi_to_low.copy_from_slice(&HI_TO_LOW_TMPL);

    // The tables are indexed by a pulse count, at most 8 per track.
    let low_len = |pulses: i16| LOW_LEN.get(pulses as usize).copied().unwrap_or(0);
    let low_mask = |pulses: i16| LOW_MASK.get(pulses as usize).copied().unwrap_or(0);

    let mut indx_flag = 0i16;
    let mut indx_flag_1 = 0i16;
    let mut indx_flag_2 = 0i16;

    for &pulses in &pulse_num[..track_num.max(0) as usize] {
        indx_flag = add(indx_flag, shr(pulses, 2));
        indx_flag_1 = add(indx_flag_1, shr(pulses, 1));
        indx_flag_2 = add(indx_flag_2, shr(pulses, 3));
    }

    let index_mask: u32 = if sub(indx_flag_2, 1) >= 0 {
        hi_to_low[7] = 9;
        0xFF_FFFF
    } else {
        if sub(indx_flag, track_num) < 0 {
            hi_to_low[4] = 1;
        }
        l_shr(0xFFFF, sub(9, hi_to_low[4])) as u32
    };

    let mut track: i16;
    let mut index: u32;
    if sub(indx_flag_1, track_num) >= 0 {
        // the unsigned states go through the signed operators of the reference
        index = l_shr(index_n[0] as i32, low_len(pulse_num[0])) as u32;
        let mut indx_tmp: i32;
        for track in 1..track_num.max(0) as usize {
            let pulse_num0 = pulse_num[track - 1];
            let pulse_num1 = pulse_num[track];
            indx_tmp = l_lshr(index_n[track] as i32, low_len(pulse_num1));
            // index = index * indx_fact[pulse_num1] + indx_tmp
            index = ul_mpy_32_32(
                index,
                ul_deposit_l(INDX_FACT.get(pulse_num1 as usize).copied().unwrap_or(0) as u16),
            );
            index = ul_add_ns_d(index, indx_tmp as u32);
            index_n[track - 1] = l_add(
                (index_n[track - 1] as i32) & low_mask(pulse_num0),
                l_lshl(index as i32, low_len(pulse_num0)) & (index_mask as i32),
            ) as u32;

            index = l_lshr(index as i32, hi_to_low[pulse_num0 as usize]) as u32;
        }
        let track_num1 = sub(track_num, 1) as usize;
        let pulse_num1 = pulse_num[track_num1];
        index_n[track_num1] = (l_add(
            (index_n[track_num1] as i32) & low_mask(pulse_num1),
            l_lshl(index as i32, low_len(pulse_num1)),
        ) & (index_mask as i32)) as u32;
        index = l_lshr(index as i32, hi_to_low[pulse_num1 as usize]) as u32;
        if sub(indx_flag, track_num) >= 0 {
            if sub(indx_flag_2, 1) >= 0 {
                idxs[0] = extract_l(index_n[0] as i32) as u16;
                idxs[1] = extract_l(l_add(
                    l_lshl(index_n[1] as i32, 8),
                    l_lshr(index_n[0] as i32, 16),
                )) as u16;
                idxs[2] = extract_l(l_lshr(index_n[1] as i32, 8)) as u16;
                idxs[3] = extract_l(index_n[2] as i32) as u16;
                idxs[4] = extract_l(l_add(
                    l_lshl(index_n[3] as i32, 8),
                    l_lshr(index_n[2] as i32, 16),
                )) as u16;
                idxs[5] = extract_l(l_lshr(index_n[3] as i32, 8)) as u16;
                track = 6;
            } else {
                for t in 0..track_num.max(0) as usize {
                    idxs[t] = extract_l(index_n[t] as i32) as u16;
                }
                track = track_num;
            }
        } else {
            idxs[0] = extract_l(l_add(l_lshl(index_n[0] as i32, 8), index_n[1] as i32)) as u16;
            idxs[1] = extract_l(l_add(l_lshl(index_n[2] as i32, 8), index_n[3] as i32)) as u16;
            track = 2;
        }
    } else {
        index = index_n[0];
        for track in 1..4usize {
            let pulse_num1 = pulse_num[track];
            index = l_add(
                l_lshl(
                    index as i32,
                    INDEX_LEN.get(pulse_num1 as usize).copied().unwrap_or(0),
                ),
                index_n[track] as i32,
            ) as u32;
        }
        track = 0;
    }
    while track < wordcnt {
        idxs[track as usize] = extract_l(index as i32) as u16;
        index = l_lshr(index as i32, 16) as u32;
        track += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findcandidates_orders_each_track_by_decreasing_magnitude() {
        let mut dn2 = [0i16; SUBFR];
        for (i, value) in dn2.iter_mut().enumerate() {
            // a unique value per position, track 0 largest at position 8
            *value = (i as i16 % 4) * 100 + (63 - i as i16);
        }
        dn2[8] = 5000;
        let mut dn2_pos = [0i16; 32];
        let mut pos_max = [0i16; 4];
        e_acelp_findcandidates(&mut dn2, &mut dn2_pos, &mut pos_max);
        assert_eq!(pos_max[0], 8);
        // the next candidate of track 0 is the position with the largest remaining value, 0
        assert_eq!(dn2_pos[1], 0);
        // every position of a track is marked selected once all 8 of a track's 16 are taken
        assert_eq!(dn2.iter().filter(|&&v| v < 0).count(), 32);
        for track in 0..4 {
            assert!(dn2_pos[track * 8..track * 8 + 8]
                .iter()
                .all(|&p| (p & 3) as usize == track));
        }
    }

    #[test]
    fn pulsesign_gives_each_position_the_sign_of_its_correlation() {
        let mut cn = [0i16; SUBFR];
        let mut dn = [0i16; SUBFR];
        for i in 0..SUBFR {
            cn[i] = if i % 2 == 0 { 3000 } else { -3000 };
            dn[i] = if i % 3 == 0 { 2000 } else { -2000 };
        }
        let before = dn;
        let (mut dn2, mut sign, mut vec) = ([0i16; SUBFR], [0i16; SUBFR], [0i16; SUBFR]);
        e_acelp_pulsesign(
            &cn, &mut dn, &mut dn2, &mut sign, &mut vec, 16384, 0x7fff, L_SUBFR,
        );
        for i in 0..SUBFR {
            assert!(sign[i] == 0x7fff || sign[i] == -0x7fff);
            // dn is made positive where the mixed correlation is negative
            assert_eq!(dn[i] != before[i], sign[i] < 0);
            assert!(dn2[i] >= 0);
            // vec holds the sign slot next to the one sign took
            assert_eq!(vec[i], if sign[i] > 0 { -0x7fff } else { 0x7fff });
        }
        // with alp = 0.5 (Q15) the correlation dn outweighs the residual cn: its sign wins
        assert!(sign[0] > 0 && sign[1] < 0 && sign[2] < 0 && sign[3] > 0);
    }

    #[test]
    fn indexing_shift_carries_the_top_bits_of_each_word_up() {
        let src = [0xF000u16, 0x0001, 0x0000];
        let mut dst = [0u16; 3];
        e_acelp_indexing_shift(3, 2, 3, &src, &mut dst);
        assert_eq!(dst[0], 0xC003);
        assert_eq!(dst[1], 0x0007);
        assert_eq!(dst[2], 0x0000);
    }

    #[test]
    fn codearithp_of_an_empty_track_is_state_zero_with_no_pulses() {
        let v = [0i16; SUBFR];
        let (mut n, mut ps, mut p) = (7u32, 7u32, 7i16);
        let mut flags = StlFlags::default();
        e_acelp_codearithp(&v, &mut n, &mut ps, &mut p, &mut flags);
        assert_eq!((n, ps, p), (0, 0, 0));
    }

    #[test]
    fn codearithp_of_one_positive_pulse_is_its_position_state() {
        let mut v = [0i16; SUBFR];
        v[4 * 5] = 512;
        let (mut n, mut ps, mut p) = (0u32, 0u32, 0i16);
        let mut flags = StlFlags::default();
        e_acelp_codearithp(&v, &mut n, &mut ps, &mut p, &mut flags);
        assert_eq!(p, 1);
        // one pulse: state = (0 << 1) + pulsestostates[5][0], range pulsestostates[16][0]
        assert_eq!(ps, PULSESTOSTATES[5][0] as u32);
        assert_eq!(n, PULSESTOSTATES[16][0] as u32);
    }

    #[test]
    fn codearithp_codes_a_negative_pulse_with_the_sign_in_the_low_bit() {
        let mut v = [0i16; SUBFR];
        v[4 * 5] = -512;
        let (mut n, mut ps, mut p) = (0u32, 0u32, 0i16);
        let mut flags = StlFlags::default();
        e_acelp_codearithp(&v, &mut n, &mut ps, &mut p, &mut flags);
        // a negative pulse adds the sign bit to the (still empty) state before its position
        assert_eq!(ps, 1 + PULSESTOSTATES[5][0] as u32);
    }

    #[test]
    fn hh_corr_of_an_impulse_is_the_scaled_impulse() {
        let mut x = [0i16; SUBFR];
        x[0] = 2048;
        let mut y = [0i16; SUBFR];
        let exponent = e_acelp_hh_corr(&x, &mut y, L_SUBFR, 3);
        assert!(y[0] > 0);
        assert!(y[1..].iter().all(|&v| v == 0));
        assert!(exponent > 0);
    }

    #[test]
    fn vec_neg_negates_and_saturates() {
        let h = [1i16, -2, i16::MIN, i16::MAX];
        let mut out = [0i16; 4];
        e_acelp_vec_neg(&h, &mut out, 4);
        assert_eq!(out, [-1, 2, i16::MAX, -i16::MAX]);
    }

    #[test]
    fn one_pulse_search_prefers_the_larger_correlation_track() {
        let mut dn = [0i16; SUBFR];
        dn[9] = 1500; // track 1
        dn[10] = 100; // track 2
        let cor = [0i16; 16];
        let (mut ps, mut alp, mut ix) = (0i16, 0i16, 0i16);
        e_acelp_1pulse_search(&[1, 2], &mut ps, &mut alp, &mut ix, &dn, &cor, &cor);
        assert_eq!(ix, 9);
        assert_eq!(ps, 1500);
    }
}
