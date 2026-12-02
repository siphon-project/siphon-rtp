//! TS 26.442 `lib_enc/subband_fft.c`: the 16-point complex FFT across 16 CLDFB time slots of each
//! of the first ten subbands, giving the spectral amplitude the CLDFB-domain VAD works on.

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::cnst::{CLDFB_NO_CHANNELS_MAX, CLDFB_NO_COL_MAX};
use crate::evs::com::basop_util::limit_scale32;
use crate::evs::enc::vad_basop::fft_vad_sqrt_l;
use crate::evs::rom::types::Complex16;
use crate::evs::rom::{M_IN_FIX16, M_WI_FIX16, M_WR_FIX16, WNK_TABLE_16};
use crate::itu::basic_ops::{
    add, extract_h, l_abs, l_add, l_deposit_l, l_mac, l_msu, l_mult, l_shl, l_shr, mult, norm_l,
    round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `DATAFFT_Q` (`lib_com/cnst_fx.h`; the generator skips it, it is only used here).
const DATAFFT_Q: i16 = 5;

/// One CLDFB buffer as `vad_proc` holds it: `CLDFB_NO_COL_MAX` time slots of
/// `CLDFB_NO_CHANNELS_MAX` subbands.
pub type CldfbSlots = [[i32; CLDFB_NO_CHANNELS_MAX as usize]; CLDFB_NO_COL_MAX as usize];

/// `ComplexMult_16`: `(y1, y2) = (x1*c1 + x2*c2, x2*c1 - x1*c2)` in Q15.
fn complex_mult_16(x1: i16, x2: i16, c1: i16, c2: i16) -> (i16, i16) {
    let y1 = add(mult(x1, c1), mult(x2, c2));
    let y2 = sub(mult(x2, c1), mult(x1, c2));
    (y1, y2)
}

/// `ffr_getSfWord32`: the headroom (leading redundant sign bits) of the first `len` values of
/// `vector`, 31 for an all-zero vector.
#[must_use]
pub fn ffr_get_sf_word32(vector: &[i32], len: i16) -> i16 {
    let mut max_val = 0i32;
    for value in vector.iter().take(len.max(0) as usize) {
        max_val = max_val.max(l_abs(*value));
    }
    if max_val != 0 {
        norm_l(max_val)
    } else {
        31
    }
}

/// `cgetpreSfWord16`: shift the 32 words of a 16-point complex vector right by `preshr` and
/// lower its exponent `num` by as much.
fn cgetpre_sf_word16(vector: &mut [Complex16; 16], preshr: i16, num: &mut i16) {
    *num = sub(*num, preshr);
    for value in vector.iter_mut() {
        value.r = shr(value.r, preshr);
        value.i = shr(value.i, preshr);
    }
}

/// `passf4_1_16`: first radix-4 pass, `cc` into `ch`, twiddled by `wa1`, `wa2`, `wa3`.
fn passf4_1_16(
    cc: &[Complex16; 16],
    ch: &mut [Complex16; 16],
    wa1: &[Complex16],
    wa2: &[Complex16],
    wa3: &[Complex16],
) {
    for i in 0..4 {
        let t2_r = add(cc[i].r, cc[i + 8].r);
        let t1_r = sub(cc[i].r, cc[i + 8].r);
        let t2_i = add(cc[i].i, cc[i + 8].i);
        let t1_i = sub(cc[i].i, cc[i + 8].i);
        let t3_r = add(cc[i + 4].r, cc[i + 12].r);
        let t4_i = sub(cc[i + 4].r, cc[i + 12].r);
        let t3_i = add(cc[i + 12].i, cc[i + 4].i);
        let t4_r = sub(cc[i + 12].i, cc[i + 4].i);

        let c2_r = add(t1_r, t4_r);
        let c4_r = sub(t1_r, t4_r);

        let c2_i = add(t1_i, t4_i);
        let c4_i = sub(t1_i, t4_i);

        ch[i].r = add(t2_r, t3_r);
        let c3_r = sub(t2_r, t3_r);

        ch[i].i = add(t2_i, t3_i);
        let c3_i = sub(t2_i, t3_i);

        (ch[i + 4].i, ch[i + 4].r) = complex_mult_16(c2_i, c2_r, wa1[i].r, wa1[i].i);
        (ch[i + 8].i, ch[i + 8].r) = complex_mult_16(c3_i, c3_r, wa2[i].r, wa2[i].i);
        (ch[i + 12].i, ch[i + 12].r) = complex_mult_16(c4_i, c4_r, wa3[i].r, wa3[i].i);
    }
}

/// `passf4_2_16`: second radix-4 pass, `cc` into `ch`.
fn passf4_2_16(cc: &[Complex16; 16], ch: &mut [Complex16; 16]) {
    for k in 0..4 {
        let t2_r = add(cc[4 * k].r, cc[4 * k + 2].r);
        let t1_r = sub(cc[4 * k].r, cc[4 * k + 2].r);
        let t2_i = add(cc[4 * k].i, cc[4 * k + 2].i);
        let t1_i = sub(cc[4 * k].i, cc[4 * k + 2].i);
        let t3_r = add(cc[4 * k + 1].r, cc[4 * k + 3].r);
        let t4_i = sub(cc[4 * k + 1].r, cc[4 * k + 3].r);
        let t3_i = add(cc[4 * k + 3].i, cc[4 * k + 1].i);
        let t4_r = sub(cc[4 * k + 3].i, cc[4 * k + 1].i);

        ch[k].r = add(t2_r, t3_r);
        ch[k + 8].r = sub(t2_r, t3_r);

        ch[k].i = add(t2_i, t3_i);
        ch[k + 8].i = sub(t2_i, t3_i);

        ch[k + 4].r = add(t1_r, t4_r);
        ch[k + 12].r = sub(t1_r, t4_r);

        ch[k + 4].i = add(t1_i, t4_i);
        ch[k + 12].i = sub(t1_i, t4_i);
    }
}

/// `cfftf_16`: the 16-point forward FFT in two radix-4 passes with block scaling. `ch` is the
/// reference's `cfft.work` (32 entries, of which the 16 used here); the result is in `c`.
fn cfftf_16(scale: &mut i16, c: &mut [Complex16; 16], ch: &mut [Complex16; 16], wa: &[Complex16]) {
    cgetpre_sf_word16(c, 3, scale);
    passf4_1_16(c, ch, &wa[0..], &wa[4..], &wa[8..]);
    cgetpre_sf_word16(ch, 2, scale);
    passf4_2_16(ch, c);
}

/// The forward FFT of one subband `i` over the 16 slots from `offset`, shared by
/// `fft16_fix_4_16` and `fft16_fix_5_16`; returns the 16 slots and the `in_specamp_Q` the
/// amplitudes are computed with.
fn fft16_fix_transform(
    sr: &CldfbSlots,
    si: &CldfbSlots,
    offset: usize,
    i: usize,
    in_specamp_q: i16,
) -> ([Complex16; 16], i16) {
    let mut max_val = l_deposit_l(0);
    for n in 0..16 {
        max_val = max_val.max(l_abs(sr[offset + n][i]));
        max_val = max_val.max(l_abs(si[offset + n][i]));
    }

    let mut resu: i16 = 30;
    if max_val != 0 {
        resu = sub(norm_l(max_val), 1);
    }

    let mut f_int2 = [Complex16::zeroed(); 16];
    for n in 0..16 {
        let sr16 = round_word(l_shl(sr[offset + n][i], resu));
        let si16 = round_word(l_shl(si[offset + n][i], resu));
        // q+16
        (f_int2[n].i, f_int2[n].r) = complex_mult_16(si16, sr16, M_IN_FIX16[n].r, M_IN_FIX16[n].i);
    }

    let mut work = [Complex16::zeroed(); 16];
    cfftf_16(&mut resu, &mut f_int2, &mut work, &WNK_TABLE_16);
    cgetpre_sf_word16(&mut f_int2, 1, &mut resu);
    let scalefactor1 = add(resu, DATAFFT_Q);

    (f_int2, add(in_specamp_q, shl(scalefactor1, 1)))
}

/// `|bin n|^2` of the twiddled FFT output `n` as the reference forms it: `(imag, real)` parts,
/// each the high word of a Q15 product with the twiddle.
fn fft16_twiddled_bin(f_int2: &[Complex16; 16], n: usize) -> (i16, i16) {
    let tmpi = l_mac(
        l_mult(f_int2[n].i, M_WR_FIX16[n]),
        f_int2[n].r,
        M_WI_FIX16[n],
    );
    let tmpr = l_msu(
        l_mult(f_int2[n].r, M_WR_FIX16[n]),
        f_int2[n].i,
        M_WI_FIX16[n],
    );
    (extract_h(tmpi), extract_h(tmpr))
}

/// `fft16_fix_4_16`: amplitudes of the even subband `i`, written to `spec_amp[i*8 + n]`.
fn fft16_fix_4_16(
    sr: &CldfbSlots,
    si: &CldfbSlots,
    offset: usize,
    i: usize,
    in_specamp_q: i16,
    tmp_q: i16,
    spec_amp: &mut [i32],
) {
    let (f_int2, in_specamp_q) = fft16_fix_transform(sr, si, offset, i, in_specamp_q);

    for n in 0..8 {
        let (tmpi_16, tmpr_16) = fft16_twiddled_bin(&f_int2, n);
        let ptmpn = l_mac0(l_mult0(tmpi_16, tmpi_16), tmpr_16, tmpr_16);

        let (tmpi_16, tmpr_16) = fft16_twiddled_bin(&f_int2, 15 - n);
        let ptmp15_n = l_add(l_mult0(tmpi_16, tmpi_16), l_mult0(tmpr_16, tmpr_16));
        let tmpspec = l_add(ptmpn, ptmp15_n);

        let mut specamp_q = 0i16;
        let tmpspec = fft_vad_sqrt_l(tmpspec, in_specamp_q, &mut specamp_q);
        spec_amp[i * 8 + n] = l_shr(tmpspec, limit_scale32(sub(specamp_q, tmp_q)));
    }
}

/// `fft16_fix_5_16`: amplitudes of the odd subband `i`, written mirrored to
/// `spec_amp[i*8 + 7 - n]`.
fn fft16_fix_5_16(
    sr: &CldfbSlots,
    si: &CldfbSlots,
    offset: usize,
    i: usize,
    in_specamp_q: i16,
    tmp_q: i16,
    spec_amp: &mut [i32],
) {
    let (f_int2, in_specamp_q) = fft16_fix_transform(sr, si, offset, i, in_specamp_q);

    for n in 0..8 {
        let (tmpi_16, tmpr_16) = fft16_twiddled_bin(&f_int2, n);
        let ptmpn = l_add(l_mult0(tmpi_16, tmpi_16), l_mult0(tmpr_16, tmpr_16));

        let (tmpi_16, tmpr_16) = fft16_twiddled_bin(&f_int2, 15 - n);
        let ptmp15_n = l_mac0(l_mult0(tmpi_16, tmpi_16), tmpr_16, tmpr_16);
        let tmpspec = l_add(ptmpn, ptmp15_n);

        let mut specamp_q = 0i16;
        let tmpspec = fft_vad_sqrt_l(tmpspec, in_specamp_q, &mut specamp_q);
        spec_amp[i * 8 + 7 - n] = l_shr(tmpspec, limit_scale32(sub(specamp_q, tmp_q)));
    }
}

/// `subband_FFT`: spectral amplitude `spec_amp[0..80]` of the first ten CLDFB subbands over 16
/// slots starting at `offset`. `fft_oq` is the Q of the CLDFB input; the amplitudes come out in
/// Q`fft_oq + 8`. (The reference takes it by pointer but never writes it.)
pub fn subband_fft(
    sr: &CldfbSlots,
    si: &CldfbSlots,
    spec_amp: &mut [i32],
    offset: i32,
    fft_oq: i16,
) {
    let offset = offset.max(0) as usize;
    let in_specamp_q = shl(sub(fft_oq, DATAFFT_Q), 1);
    let tmp_q = add(fft_oq, 8);

    for i in (0..10).step_by(2) {
        fft16_fix_4_16(sr, si, offset, i, in_specamp_q, tmp_q, spec_amp);
    }

    for i in (1..10).step_by(2) {
        fft16_fix_5_16(sr, si, offset, i, in_specamp_q, tmp_q, spec_amp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headroom_of_a_zero_vector_is_31() {
        assert_eq!(ffr_get_sf_word32(&[0, 0, 0], 3), 31);
    }

    #[test]
    fn headroom_uses_the_largest_magnitude_of_the_prefix() {
        // |-4| = 4 has 28 redundant bits; the value past `len` is ignored
        assert_eq!(ffr_get_sf_word32(&[1, -4, 1 << 30], 2), 28);
        assert_eq!(ffr_get_sf_word32(&[i32::MIN], 1), 0);
    }

    #[test]
    fn complex_multiply_rotates_by_a_quarter_turn() {
        // x = 1.0-ish (16384 = 0.5), c = 0 + 1i in Q15 saturated: (x1*c1 + x2*c2, x2*c1 - x1*c2)
        assert_eq!(complex_mult_16(0, 16384, 0, 32767), (16383, 0));
    }

    #[test]
    fn a_silent_cldfb_gives_a_silent_spectrum() {
        let zero: CldfbSlots = [[0; CLDFB_NO_CHANNELS_MAX as usize]; CLDFB_NO_COL_MAX as usize];
        let mut spec_amp = [7i32; 120];
        subband_fft(&zero, &zero, &mut spec_amp, 0, 14);
        assert!(spec_amp[..80].iter().all(|value| *value == 0));
        assert_eq!(spec_amp[80], 7);
    }
}
