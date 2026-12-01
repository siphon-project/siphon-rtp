//! Targets of the codebook searches and the impulse response of the weighted synthesis filter (TS
//! 26.442 `lib_enc/find_tar_fx.c`; TS 26.445 §5.2.3.1.1 and 5.2.3.1.2, AMR-WB TS 26.190 §5.3 and
//! 5.4).

use crate::evs::cnst::{L_SUBFR, M};
use crate::evs::com::deemph::{deemph, deemph2};
use crate::evs::com::preemph::preemph_copy;
use crate::evs::com::residu::{residu3, residu3_lc};
use crate::evs::com::syn_filt::{syn_filt_s, syn_filt_s_lc};
use crate::evs::com::tools::{copy_scale_sig, scale_sig};
use crate::itu::basic_ops::extract_h;
use crate::itu::basic_ops::{add, l_add, l_mult, l_shl, l_sub, norm_s, shr, sub};

/// The reference's `Flag Overflow` over the impulse response loops of [`find_targets`], where it
/// is cleared (`Overflow = 0`) and read once (`if (Overflow)`). Every operator the loops use sets
/// it exactly when it saturates: `L_mult` (-32768 squared), `L_sub` (the accumulation) and `L_shl`
/// (the scaling) and the `L_add` of `round_fx`. Each is compared against the same arithmetic done
/// wide, so no operator is restated.
#[derive(Debug, Default, Clone, Copy)]
struct OverflowFlag(bool);

impl OverflowFlag {
    fn l_mult(&mut self, var1: i16, var2: i16) -> i32 {
        if var1 == i16::MIN && var2 == i16::MIN {
            self.0 = true;
        }
        l_mult(var1, var2)
    }

    /// `L_msu(L_var3, var1, var2)` = `L_sub(L_var3, L_mult(var1, var2))`.
    fn l_msu(&mut self, l_var3: i32, var1: i16, var2: i16) -> i32 {
        let product = self.l_mult(var1, var2);
        let difference = l_sub(l_var3, product);
        if i64::from(l_var3) - i64::from(product) != i64::from(difference) {
            self.0 = true;
        }
        difference
    }

    /// `L_shl(L_var1, var2)` for a positive `var2` (the only one the loops use).
    fn l_shl(&mut self, l_var1: i32, var2: i16) -> i32 {
        let shifted = l_shl(l_var1, var2);
        if var2 > 0 && i64::from(l_var1) << var2.min(31) != i64::from(shifted) {
            self.0 = true;
        }
        shifted
    }

    /// `round_fx(L_var1)` = `extract_h(L_add(L_var1, 0x8000))`.
    fn round_fx(&mut self, l_var1: i32) -> i16 {
        let rounded = l_add(l_var1, 0x8000);
        if i64::from(l_var1) + 0x8000 != i64::from(rounded) {
            self.0 = true;
        }
        extract_h(rounded)
    }
}

/// The three loops of the impulse response `h1[0..l_subfr]` of `Ap(z) / Aq(z)` (`aqs` is `Aq`
/// scaled to the headroom of `Ap`, `s2` the matching factor of `Ap[i]`, `s` the output shift).
/// Returns whether the reference's `Overflow` was raised by any operator on the way.
fn impulse_response(
    ap: &[i16],
    aqs: &[i16; M as usize + 1],
    h1: &mut [i16],
    s: i16,
    s2: i16,
    l_subfr: usize,
) -> bool {
    let order = M as usize;
    let mut overflow = OverflowFlag::default();

    for i in 0..order {
        let mut l_tmp = overflow.l_mult(ap[i], s2);
        for j in 1..=i {
            l_tmp = overflow.l_msu(l_tmp, aqs[j], h1[i - j]);
        }
        let shifted = overflow.l_shl(l_tmp, s);
        h1[i] = overflow.round_fx(shifted);
    }
    let mut l_tmp = overflow.l_mult(ap[order], s2);
    for j in 1..=order {
        l_tmp = overflow.l_msu(l_tmp, aqs[j], h1[order - j]);
    }
    let shifted = overflow.l_shl(l_tmp, s);
    h1[order] = overflow.round_fx(shifted);
    for i in order + 1..l_subfr {
        let mut l_tmp = overflow.l_msu(0, aqs[1], h1[i - 1]);
        for j in 2..=order {
            l_tmp = overflow.l_msu(l_tmp, aqs[j], h1[i - j]);
        }
        let shifted = overflow.l_shl(l_tmp, s);
        h1[i] = overflow.round_fx(shifted);
    }
    overflow.0
}

/// `find_targets_fx`: for the subframe at `i_subfr`, the target `xn` of the closed-loop pitch
/// search (the weighted speech minus the zero-input response, Q(Q_new - 1)), if `cn` is given the
/// target `cn` in the residual domain for the innovation search (Q(Q_new)), and the impulse
/// response `h1` of the weighted synthesis filter.
///
/// `speech` is the speech buffer and `speech_at` the index the reference's `speech` pointer points
/// at (the filter history before it is read, `speech[i_subfr - M..]`); `mem_syn` the synthesis
/// filter memory, `mem_w0` the weighting filter denominator memory, `p_aq` the interpolated
/// quantized `A(z)` of the subframe (Q12), `res` the residual of the frame, `ap` the unquantized
/// `A(z)` with bandwidth expansion (Q12) and `tilt_fac` the tilt factor (Q15).
#[allow(clippy::too_many_arguments)]
pub fn find_targets(
    speech: &[i16],
    speech_at: usize,
    mem_syn: &[i16],
    i_subfr: i16,
    mem_w0: &mut i16,
    p_aq: &[i16],
    res: &[i16],
    l_subfr: i16,
    ap: &[i16],
    tilt_fac: i16,
    xn: &mut [i16],
    cn: Option<&mut [i16]>,
    h1: &mut [i16],
) {
    let order = M as usize;
    let length = l_subfr.max(0) as usize;
    let subframe_at = i_subfr.max(0) as usize;
    let mut temp = [0i16; M as usize + 5 * L_SUBFR as usize]; // error of quantization

    // Find the target vector for excitation search:
    //
    //             |------|  res[n]
    // speech[n]---| A(z) |--------
    //             |------|       |   |--------| error[n]  |------|
    //                   zero -- (-)--| 1/A(z) |-----------| W(z) |-- target
    //                   exc          |--------|           |------|
    //
    // Instead of subtracting the zero-input response of filters from the weighted input speech,
    // the above configuration is used to compute the target vector.
    for i in 0..order {
        temp[i] = sub(speech[speech_at + subframe_at + i - order], mem_syn[i]);
    }
    {
        // Syn_filt_s(1, p_Aq, M, &res[i_subfr], temp+M, L_subfr, temp, 0): the output follows the
        // memory it is computed from
        let (memory, output) = temp.split_at_mut(order);
        syn_filt_s(1, p_aq, M, &res[subframe_at..], output, l_subfr, memory, 0);
        // error in Q_new -1
    }
    residu3(ap, &temp, order, xn, l_subfr, 0); // xn in Q_new -1
    deemph(xn, tilt_fac, l_subfr, mem_w0); // xn in Q_new -1

    // Find target in residual domain (cn[]) for innovation search
    if let Some(cn) = cn {
        let half = L_SUBFR / 2;
        // first half: xn[] --> cn[]
        temp[0] = 0;
        preemph_copy(xn, cn, tilt_fac, half, &mut temp[0]);
        syn_filt_s_lc(1, ap, cn, &mut temp, half); // Q-1 -> Q-2
        residu3_lc(p_aq, M, &temp, cn, half, 1); // Q-2 -> Q-1
        scale_sig(cn, half, 1);

        // second half: res[] --> cn[] (approximated and faster)
        let half = half as usize;
        cn[half..2 * half].copy_from_slice(&res[subframe_at + half..subframe_at + 2 * half]);
    }

    // Compute impulse response, h1[], of weighted synthesis filter
    let scale = norm_s(ap[0]);
    let scaleq = norm_s(p_aq[0]);
    let d = sub(scaleq, scale);
    let mut aqs = [0i16; M as usize + 1];
    let s;
    let mut s2;
    if d >= 0 {
        aqs.copy_from_slice(&p_aq[..=order]);
        s = add(scaleq, 1);
        s2 = shr(16384, d);
    } else {
        copy_scale_sig(p_aq, &mut aqs, M + 1, d);
        s = add(scale, 1);
        s2 = 16384;
    }
    // Overflow = 0; the loops raise it when any operator saturates
    if impulse_response(ap, &aqs, h1, s, s2, length) {
        s2 = shr(s2, 1);
        let _ = impulse_response(ap, &aqs, h1, s, s2, length);
    }

    let mut tmp = 0;
    deemph2(h1, tilt_fac, l_subfr, &mut tmp);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Ap` = `Aq` = 1 - 0.5 z^-1 in Q12.
    fn first_order_filter() -> [i16; 17] {
        let mut a = [0i16; 17];
        a[0] = 4096;
        a[1] = -2048;
        a
    }

    #[test]
    fn the_impulse_response_of_identical_filters_is_a_unit_impulse() {
        // Ap/Aq = 1, so h1 is 1 followed by zeros (then de-emphasised and halved by Deemph2)
        let a = first_order_filter();
        let speech = [0i16; 16 + 64];
        let mem_syn = [0i16; 16];
        let res = [0i16; 64];
        let mut mem_w0 = 0;
        let (mut xn, mut cn, mut h1) = ([0i16; 64], [0i16; 64], [0i16; 64]);
        find_targets(
            &speech,
            16,
            &mem_syn,
            0,
            &mut mem_w0,
            &a,
            &res,
            64,
            &a,
            0,
            &mut xn,
            Some(&mut cn),
            &mut h1,
        );
        assert_eq!(h1[0], 8192, "the impulse 1.0 (Q14) halved by Deemph2");
        assert!(h1[1..].iter().all(|&v| v == 0));
        assert_eq!(xn, [0; 64], "no speech and no memory leave a zero target");
        assert_eq!(cn, [0; 64]);
    }

    #[test]
    fn a_synthesis_memory_shows_up_as_the_ringing_of_the_quantized_filter() {
        // Ap = 1, Aq = 1 - 0.5 z^-1: the target is the zero-input response of 1/Aq to the
        // difference of the speech and the synthesis memory (here -1000 at the last history sample)
        let aq = first_order_filter();
        let mut ap = [0i16; 17];
        ap[0] = 4096;
        let speech = [0i16; 16 + 64];
        let mut mem_syn = [0i16; 16];
        mem_syn[15] = 1000;
        let res = [0i16; 64];
        let mut mem_w0 = 0;
        let (mut xn, mut h1) = ([0i16; 64], [0i16; 64]);
        find_targets(
            &speech,
            16,
            &mem_syn,
            0,
            &mut mem_w0,
            &aq,
            &res,
            64,
            &ap,
            0,
            &mut xn,
            None,
            &mut h1,
        );
        // the ringing -500, -250, -125, ... decays by the pole at 0.5
        assert!(
            xn[0] < 0 && xn[1] < 0 && xn[1].abs() < xn[0].abs(),
            "{:?}",
            &xn[..4]
        );
    }

    #[test]
    fn the_overflow_flag_follows_the_saturating_operators() {
        let mut flag = OverflowFlag::default();
        assert_eq!(flag.l_msu(10, 3, 4), 10 - 24);
        assert_eq!(flag.l_shl(1000, 3), 8000);
        assert_eq!(flag.round_fx(0x1_0000), 1);
        assert!(!flag.0);
        let mut flag = OverflowFlag::default();
        let _ = flag.l_shl(0x4000_0000, 1);
        assert!(flag.0, "L_shl saturated");
        let mut flag = OverflowFlag::default();
        let _ = flag.round_fx(0x7fff_8000);
        assert!(flag.0, "the rounding addition saturated");
        let mut flag = OverflowFlag::default();
        let _ = flag.l_msu(0, i16::MIN, i16::MIN);
        assert!(flag.0, "L_mult of -32768 squared saturated");
        let mut flag = OverflowFlag::default();
        let _ = flag.l_msu(i32::MIN, 1, 1);
        assert!(flag.0, "L_sub saturated");
    }

    #[test]
    fn the_second_half_of_the_residual_target_is_the_residual() {
        let a = first_order_filter();
        let speech = [0i16; 16 + 64];
        let mem_syn = [0i16; 16];
        let res: Vec<i16> = (0..64).map(|i| i * 10).collect();
        let mut mem_w0 = 0;
        let (mut xn, mut cn, mut h1) = ([0i16; 64], [0i16; 64], [0i16; 64]);
        find_targets(
            &speech,
            16,
            &mem_syn,
            0,
            &mut mem_w0,
            &a,
            &res,
            64,
            &a,
            0,
            &mut xn,
            Some(&mut cn),
            &mut h1,
        );
        assert_eq!(&cn[32..], &res[32..]);
    }
}
