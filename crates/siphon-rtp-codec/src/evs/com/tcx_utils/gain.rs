//! `tcx_get_gain` of `lib_com/tcx_utils.c`: the least-squares gain between two spectra.

use crate::itu::basic_ops::{abs_s, add, div_s, l_deposit_l, l_shl, norm_l, round_word, shl, sub};
use crate::itu::stl2009::l_mac0;

/// `tcx_get_gain`: the gain `<x, y> / <y, y>` of the spectra `x` (exponent `x_e`) and `y`
/// (`y_e`) over `n` lines, as `(gain, gain_e)` with the energy of `y` (`en_y`, `en_y_e`) as a
/// by-product (`None` when the caller does not want it).
pub fn tcx_get_gain(
    x: &[i32],
    x_e: i16,
    y: &[i32],
    y_e: i16,
    n: i16,
    gain: &mut i16,
    gain_e: &mut i16,
    en_y: Option<&mut i32>,
    en_y_e: Option<&mut i16>,
) {
    let n = n.max(0) as usize;
    let mut max_x = l_deposit_l(1);
    let mut max_y = l_deposit_l(1);
    let mut min_x = l_deposit_l(-1);
    let mut min_y = l_deposit_l(-1);
    for i in 0..n {
        if x[i] > 0 {
            max_x = max_x.max(x[i]);
        }
        if x[i] < 0 {
            min_x = min_x.min(x[i]);
        }
        if y[i] > 0 {
            max_y = max_y.max(y[i]);
        }
        if y[i] < 0 {
            min_y = min_y.min(y[i]);
        }
    }
    let mut sx = norm_l(max_x).min(norm_l(min_x));
    let mut sy = norm_l(max_y).min(norm_l(min_y));
    sx = sub(sx, 4);
    sy = sub(sy, 4);

    let mut ener = l_deposit_l(0);
    let mut corr = l_deposit_l(0);
    for i in 0..n {
        let tmp = round_word(l_shl(y[i], sy));
        ener = l_mac0(ener, tmp, tmp);
        corr = l_mac0(corr, tmp, round_word(l_shl(x[i], sx)));
    }

    if ener == 0 {
        ener = l_deposit_l(1);
    }

    let mut ener_e = add(shl(sub(y_e, sy), 1), 1);
    let mut corr_e = add(sub(add(x_e, y_e), add(sx, sy)), 1);

    let mut tmp = sub(norm_l(corr), 1);
    corr = l_shl(corr, tmp);
    corr_e = sub(corr_e, tmp);

    tmp = norm_l(ener);
    ener = l_shl(ener, tmp);
    ener_e = sub(ener_e, tmp);

    tmp = div_s(abs_s(round_word(corr)), round_word(ener));
    if corr < 0 {
        tmp = crate::itu::basic_ops::negate(tmp);
    }

    *gain = tmp;
    *gain_e = sub(corr_e, ener_e);

    if let Some(en_y) = en_y {
        *en_y = ener;
    }
    if let Some(en_y_e) = en_y_e {
        *en_y_e = ener_e;
    }
}
