//! TS 26.442 `lib_enc/diffcod_fx.c`: differential coding of the quantised band-energy indices of
//! the HQ low rate cores (TS 26.445 §5.3.4.2.2.5). (`diffcod_fx`, the HQ high rate core's, is not
//! executed by the low rate cores and is not ported.)
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::itu::basic_ops::{add, sub};

/// `diffcod_lrmdct_fx`: the differential code `difidx[0..n]` of the indices `y[0..n]` (the first
/// relative to the reference `be_ref`), limited to `thr_l..=thr_h` (the limits of a transient frame
/// or of a stationary one). `y` is adjusted to what the limited code decodes to.
pub fn diffcod_lrmdct(n: i16, be_ref: i16, y: &mut [i16], difidx: &mut [i16], is_transient: i16) {
    let (thr_l, thr_h): (i16, i16) = if is_transient != 0 {
        (-15, 16)
    } else {
        (-32, 31)
    };

    difidx[0] = sub(y[0], be_ref);
    if sub(difidx[0], thr_h) > 0 {
        difidx[0] = thr_h;
        y[0] = add(be_ref, thr_h);
    }

    if sub(difidx[0], thr_l) < 0 {
        difidx[0] = thr_l;
        y[0] = add(be_ref, thr_l);
    }

    let m = sub(n, 1);
    for i in (1..=m.max(0) as usize).rev() {
        let r = i - 1;
        let k = sub(y[i], y[r]);
        if sub(k, thr_l) < 0 {
            y[r] = sub(y[i], thr_l);
        }
    }

    for i in 1..n.max(0) as usize {
        let r = i - 1;
        let mut k = sub(y[i], y[r]);
        if sub(k, thr_h) > 0 {
            k = thr_h;
            y[i] = add(y[r], thr_h);
        }
        difidx[i] = k;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_difference_beyond_the_limit_is_clamped_and_y_follows() {
        let mut y = [100i16, 90];
        let mut difidx = [0i16; 2];
        diffcod_lrmdct(2, 10, &mut y, &mut difidx, 0);
        assert_eq!(difidx[0], 31);
        assert_eq!(y[0], 41);
    }

    #[test]
    fn a_drop_below_the_lower_limit_lifts_the_previous_index() {
        // y[1] - y[0] = -40 < -32 in a stationary frame: y[0] is raised so the code can follow
        let mut y = [50i16, 10];
        let mut difidx = [0i16; 2];
        diffcod_lrmdct(2, 50, &mut y, &mut difidx, 0);
        assert_eq!((y[0], difidx[1]), (42, -32));
    }

    #[test]
    fn a_rise_above_the_upper_limit_lowers_the_index() {
        let mut y = [0i16, 40];
        let mut difidx = [0i16; 2];
        diffcod_lrmdct(2, 0, &mut y, &mut difidx, 1);
        assert_eq!((y[1], difidx[1]), (16, 16));
    }
}
