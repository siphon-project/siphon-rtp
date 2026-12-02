//! Multi-rate indexing of a point of the lattice RE8 (TS 26.442 `lib_enc/re8_cod_fx.c`; TS 26.445
//! §5.2.3.1.6).

use crate::evs::cnst::NB_LEADER;
use crate::evs::com::re8_util::re8_vor;
use crate::evs::enc::lead_indexing::re8_compute_base_index;
use crate::itu::basic_ops::sub;

/// `re8_cod_fx`: the index of the RE8 point `x` (8 integers): the codebook number `n` (0, 2, 3,
/// 4, ...), the index `i` of its codevector in Q2, Q3 or Q4 (only for `n > 0`) and the Voronoi
/// index `k` (8 values, only for `n > 4`). A point that no AVQ subquantiser holds (it can happen
/// for extremely strong onsets at the end of the frame) is coded as Q0 and `x` is cleared.
pub fn re8_cod(x: &mut [i16], n: &mut i16, i: &mut u16, k: &mut [i16]) {
    let mut ka_fx: i16 = 0;
    let mut c_fx = [0_i16; 8];

    // decompose x as x = 2^r c + v, where r is an integer >=0, c is an element of Q0, Q2, Q3 or
    // Q4, and v is an element of a Voronoi code in RE8 (if r=0, x=c); this also yields the index
    // k[] of v and the identifier ka of the absolute leader related to c
    re8_vor(x, n, k, &mut c_fx, &mut ka_fx);

    // safeguard in case that the AVQ subquantizer is not found
    if sub(ka_fx, NB_LEADER) >= 0 {
        *n = 0;
        x[..8].fill(0);
    }

    // compute the index I (only if c is in Q2, Q3 or Q4)
    if *n > 0 {
        re8_compute_base_index(&c_fx, ka_fx, i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index_of(x: [i16; 8]) -> (i16, u16, [i16; 8], [i16; 8]) {
        let mut x = x;
        let (mut n, mut index, mut k) = (0x5555, 0xBEEF, [0i16; 8]);
        re8_cod(&mut x, &mut n, &mut index, &mut k);
        (n, index, k, x)
    }

    #[test]
    fn the_origin_is_q0_and_writes_no_index() {
        let (n, index, k, x) = index_of([0; 8]);
        assert_eq!((n, index, k, x), (0, 0xBEEF, [0; 8], [0; 8]));
    }

    #[test]
    fn base_codebook_points_get_their_offset_and_sign_bits() {
        // Known answers of the reference (the leader offsets are the first entries of `Is_fx`).
        assert_eq!(index_of([2, 2, 0, 0, 0, 0, 0, 0]).0, 2);
        assert_eq!(index_of([2, 2, 0, 0, 0, 0, 0, 0]).1, 128);
        assert_eq!(index_of([1; 8]).1, 0);
        assert_eq!(index_of([-1; 8]).1, 127);
        assert_eq!(index_of([4, 0, 0, 0, 0, 0, 0, 0]).1, 240);
        let (n, index, ..) = index_of([3, 1, 1, 1, 1, 1, 1, 1]);
        assert_eq!((n, index), (3, 1376));
        let (n, index, ..) = index_of([-2, 2, 2, -2, 2, 0, 0, 2]);
        assert_eq!((n, index), (4, 1636));
    }

    #[test]
    fn a_voronoi_extension_returns_its_index_vector() {
        let (n, index, k, x) = index_of([4, -4, -4, 4, 0, 2, 2, -4]);
        assert_eq!((n, index), (6, 241));
        assert_eq!(k, [0, 0, 0, 0, 0, 1, 1, 0]);
        // the point itself is untouched
        assert_eq!(x, [4, -4, -4, 4, 0, 2, 2, -4]);
    }

    #[test]
    fn a_point_no_subquantiser_holds_is_coded_as_q0_and_cleared() {
        let (n, index, _, x) = index_of([2721, -5593, 4423, 6051, -5653, 7331, 3595, -4187]);
        assert_eq!((n, index, x), (0, 0xBEEF, [0; 8]));
    }
}
