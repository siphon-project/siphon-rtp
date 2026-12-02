//! RE8 lattice utilities (TS 26.442 `lib_com/re8_util_fx.c`; TS 26.445 §6.1.4.2.1): the decoder's
//! `re8_k2y_fx` and the encoder's `re8_vor_fx` with its two file-local helpers.

use crate::evs::cnst::{NB_LEADER, NB_SPHERE};
use crate::evs::com::re8_ppv::re8_ppv;
use crate::evs::rom::{DA_ID_FX, DA_NB_FX, DA_NQ_FX, DA_POS_FX};
use crate::itu::basic_ops::{
    add, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_msu, l_mult, l_shl, l_shr, l_sub, shl,
    shr, sub,
};

/// `re8_vor_fx`: multi-rate RE8 indexing by Voronoi extension. Decomposes the RE8 point `y`
/// (8 integers) as `y = c` (codebook number `n` = 0, 2, 3 or 4) or `y = 2^r c + v` with `c` in Q3
/// or Q4 and `v` a Voronoi codevector (`n = n' + 2r`, `n'` = 3 or 4); returns the codebook number
/// in `n`, the Voronoi index in `k` (only written for `n > 4`), the codevector in `c` and the
/// identifier of its absolute leader in `ka`.
pub fn re8_vor(y: &[i16], n: &mut i16, k: &mut [i16], c: &mut [i16], ka: &mut i16) {
    let mut k_tmp = [0_i16; 8];
    let mut v = [0_i16; 8];
    let mut c_tmp = [0_i16; 8];
    let mut k_mod = [0_i16; 8];

    // verify if y is in Q0, Q2, Q3 or Q4: a fast search through the absolute leader of y, whose
    // identifier ka a translation table maps to the codebook number (n = 0, 2, 3, 4 or out = 100)
    *ka = re8_identify_absolute_leader(y);
    *n = at(&DA_NQ_FX, *ka);

    if sub(*n, 4) <= 0 {
        c[..8].copy_from_slice(&y[..8]);
        return;
    }

    // initialize r and m=2^r based on || y ||^2/8
    let mut l_tmp = l_mult(y[0], y[0]);
    for &value in &y[1..8] {
        l_tmp = l_mac(l_tmp, value, value);
    }
    let mut l_sphere = l_shr(l_tmp, 5 + 1); // *0.125*0.25  / 2 to remove L_mac effect

    let mut r: i16 = 1;
    while l_sphere > 11 {
        r = add(r, 1);
        l_sphere >>= 2;
    }
    // the coordinates of y in the RE8 basis
    re8_coord(y, &mut k_mod);

    // m and the mask needed for modulo m (for Voronoi coding)
    let mut mask = sub(shl(1, r), 1); // 0x0..011...1

    // find the minimal value of r (or equivalently of m) in 2 iterations
    for _iter in 0..2 {
        // compute v such that y is in m RE_8 +v (by Voronoi coding)
        for i in 0..8 {
            k_tmp[i] = k_mod[i] & mask;
        }
        re8_k2y(&k_tmp, r, &mut v);

        // compute c = (y-v)/m (y is in RE8, c is also in RE8 by definition of v)
        for i in 0..8 {
            c_tmp[i] = shr(sub(y[i], v[i]), r);
        }

        // verify if c_tmp is in Q2, Q3 or Q4; n_tmp = 2, 3, 4 or out = 100 (n = 0 is not possible)
        let ka_tmp = re8_identify_absolute_leader(&c_tmp);
        let mut n_tmp = at(&DA_NQ_FX, ka_tmp);

        if sub(n_tmp, 4) > 0 {
            // c is not in Q2, Q3 or Q4: use m = 2^(r+1) instead of 2^r
            r = add(r, 1);
            mask = add(shl(mask, 1), 1); // mask = m-1 <- this is less complex
        } else {
            // c is in Q2, Q3 or Q4: y = m c + v is valid. Q2 is a subset of Q3, so indicate n=3
            // instead of n=2 (for n>4, n=n'+2r with n'=3 or 4)
            n_tmp = n_tmp.max(3);

            // save current values into ka, n, k and c
            *ka = ka_tmp;
            *n = add(n_tmp, shl(r, 1));
            k[..8].copy_from_slice(&k_tmp);
            c[..8].copy_from_slice(&c_tmp);

            // try m = 2^(r-1) instead of 2^r to be sure that m is minimal
            r = sub(r, 1);
            mask = shr(mask, 1);
        }
    }
}

/// `table[index]`, 0 past the table (the reference's tables are indexed inside them by `ka`).
fn at(table: &[i16], index: i16) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// `re8_identify_absolute_leader_fx`: the identifier `ka` of the absolute leader of the RE8 point
/// `y` among those of Q0, Q2, Q3 and Q4 (`NB_LEADER` for Q0, `NB_LEADER + 1` for an outlier).
fn re8_identify_absolute_leader(y: &[i16]) -> i16 {
    // the RE8 shell number s = (y1^2+...+y8^2)/8 and C=(y1^2, ..., y8^2)
    let mut ls = l_mult(y[0], y[0]);
    for &value in &y[1..8] {
        ls = l_mac(ls, value, value);
    }
    let s = extract_h(l_shl(ls, 16 - (3 + 1))); // s can saturate here

    // by default, ka = index of last element of the table (to indicate an outlier); if s=0, y=0
    // i.e. y is in Q0
    let mut ka = NB_LEADER;
    if s != 0 {
        ka = NB_LEADER + 1;
        // the maximal value of s for y in Q0, Q2, Q3 or Q4 is NB_SPHERE; above, y is an outlier
        if sub(s, NB_SPHERE) <= 0 {
            // the unique identifier id of the absolute leader of y: s = (y1^4 + ... + y8^4)/8
            let mut c = l_mult(y[0], y[0]);
            let mut tmp16 = extract_h(l_shl(c, 16 - 1));
            let mut l_tmp = l_mult(tmp16, tmp16);
            for &value in &y[1..8] {
                c = l_mult(value, value);
                tmp16 = extract_h(l_shl(c, 16 - 1));
                l_tmp = l_mac(l_tmp, tmp16, tmp16);
            }
            let id = extract_h(l_shl(l_tmp, 16 - (3 + 1))); // id can saturate to 8192

            // search id among the leaders of the shell of number s
            let shell = usize::try_from(s - 1).unwrap_or(0);
            let nb = at(&DA_NB_FX, shell as i16);
            let mut pos = at(&DA_POS_FX, shell as i16);
            for _ in 0..nb {
                if sub(id, at(&DA_ID_FX, pos)) == 0 {
                    ka = pos;
                    break;
                }
                pos = add(pos, 1);
            }
        }
    }
    ka
}

/// `re8_coord_fx`: the coordinates `k` = y M^-1 of the RE8 point `y` in the RE8 basis.
fn re8_coord(y: &[i16], k: &mut [i16]) {
    // M = 1/4 [ 1          ]
    //         [-1  2       ]
    //         [ |    \     ]
    //         [-1       2  ]
    //         [ 5 -2 _ -2 4]
    k[7] = y[7];
    let tmp = y[7];
    let mut sum = add(y[7], shl(y[7], 2));

    for i in (1..=6).rev() {
        // apply factor 2/4 from M^-1
        k[i] = shr(sub(y[i], tmp), 1);
        sum = sub(sum, y[i]);
    }
    // apply factor 1/4 from M^-1
    k[0] = shr(add(y[0], sum), 2);
}

/// `re8_k2y_fx`: the point `y` of RE8 of Voronoi index `k` (8 values) for the Voronoi modulo
/// `2^m`.
pub fn re8_k2y(k: &[i16], m: i16, y: &mut [i16]) {
    let mut ytp = [0_i32; 8];
    let mut z = [0_i32; 8];

    // compute y = k M and z=(y-a)/m, where
    //   M = [4        ]
    //       [2 2      ]
    //       [|   \    ]
    //       [2     2  ]
    //       [1 1 _ 1 1]
    //   a=(2,0,...,0)
    let m_tmp = sub(15, m);

    let mut l_sum = l_deposit_l(k[7]);
    ytp[7] = l_sum;
    z[7] = l_shl(l_sum, m_tmp); // (int)(floor(y[7]*QR+0.5))>>m

    for i in (1..=6).rev() {
        let l_tmp = l_deposit_l(shl(k[i], 1));
        l_sum = l_add(l_sum, l_tmp);
        ytp[i] = l_add(ytp[7], l_tmp);
        z[i] = l_shl(ytp[i], m_tmp);
    }

    l_sum = l_add(l_sum, l_deposit_l(shl(k[0], 2)));
    ytp[0] = l_sum;
    z[0] = l_shl(l_sub(l_sum, 2), m_tmp);

    // find nearest neighbor v of z in infinite RE8
    let mut v = [0_i16; 8];
    re8_ppv(&z, &mut v);

    // compute y -= m v
    let mm = shr(shl(1, m), 1); // shr to remove effect of L_mult in L_msu
    for i in 0..8 {
        let l_tmp = l_msu(ytp[i], v[i], mm);
        y[i] = extract_l(l_tmp);
    }
}

#[cfg(test)]
mod vor_tests {
    use super::*;

    fn decompose(y: [i16; 8]) -> (i16, i16, [i16; 8], [i16; 8]) {
        let (mut n, mut ka, mut k, mut c) = (0x5555, 0x5555, [0i16; 8], [0i16; 8]);
        re8_vor(&y, &mut n, &mut k, &mut c, &mut ka);
        (n, ka, k, c)
    }

    #[test]
    fn base_codebook_points_are_their_own_codevector() {
        // Known answers of the reference: the absolute leader and the codebook number.
        assert_eq!(decompose([0; 8]).0, 0);
        assert_eq!(decompose([0; 8]).1, NB_LEADER);
        let (n, ka, _, c) = decompose([3, 1, 1, 1, 1, 1, 1, 1]);
        assert_eq!((n, ka), (3, 3));
        assert_eq!(c, [3, 1, 1, 1, 1, 1, 1, 1]);
        assert_eq!(decompose([1; 8]).1, 0);
        assert_eq!(decompose([2, 2, 0, 0, 0, 0, 0, 0]).1, 1);
    }

    #[test]
    fn a_point_outside_q4_is_split_into_a_scaled_codevector_and_a_voronoi_index() {
        let (n, ka, k, c) = decompose([4, -4, -4, 4, 0, 2, 2, -4]);
        assert_eq!(n, 6); // n' + 2r with n' = 4, r = 1
        assert_eq!(k, [0, 0, 0, 0, 0, 1, 1, 0]);
        assert!(usize::try_from(ka).is_ok_and(|ka| ka < NB_LEADER as usize));
        // y = 2^r c + v with the Voronoi codevector v of the index k
        let mut v = [0i16; 8];
        re8_k2y(&k, 1, &mut v);
        let y = [4, -4, -4, 4, 0, 2, 2, -4];
        for i in 0..8 {
            assert_eq!(2 * c[i] + v[i], y[i], "coordinate {i}");
        }
    }

    #[test]
    fn the_coordinates_invert_the_lattice_basis() {
        // k = y M^-1 for the all-ones point is (0, ..., 0, 1) of the last basis vector
        let mut k = [0i16; 8];
        re8_coord(&[1; 8], &mut k);
        assert_eq!(k[7], 1);
        assert_eq!(k[1..7], [0; 6]);
    }
}
