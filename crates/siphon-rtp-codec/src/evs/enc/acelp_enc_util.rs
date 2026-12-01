//! Helpers of the algebraic codebook search shared by the ACELP encoders (TS 26.442
//! `lib_enc/acelp_enc_util.c`): the Toeplitz product, the weighted code, the target convolution,
//! the code builder and the pulse search order.

use crate::evs::cnst::{L_SUBFR, L_SUBFR16K, NPMAXPT};
use crate::evs::com::tools::{copy_scale_sig_32_16, set16};
use crate::evs::rom::types::PulseConfig;
use crate::evs::rom::E_ROM_TIPOS;
use crate::itu::basic_ops::{
    add, extract_h, l_abs, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr, norm_l, round_word,
    shl, shr, sub,
};
use crate::itu::stl2009::l_msu0;

const SUBFR: usize = L_SUBFR as usize;

/// `_1_Q9`: 1.0 in Q9.
const ONE_Q9: i16 = 0x200;

/// `TAG_ACELP_SUBFR_LOOP_START` of the bitstream index enum of `lib_com/cnst_fx.h`: the first slot
/// of the subframe loop, which the indices of the algebraic codebook and of the gains all name
/// (`IND_ALG_CDBK_1T64`, `IND_ALG_CDBK_2T32`, `IND_ALG_CDBK_4T64`, `IND_ALG_CDBK_4T64_1`,
/// `IND_ALG_CDBK_4T64_2`, `IND_GAIN`, ... are all this value).
pub const IND_ACELP_SUBFR_LOOP_START: i16 = 95;

/// `enum TRACKPOS` of `lib_com/cnst_fx.h`.
pub const TRACKPOS_FIXED_FIRST: i8 = 0;
pub const TRACKPOS_FIXED_EVEN: i8 = 1;
pub const TRACKPOS_FIXED_TWO: i8 = 3;

/// `E_ACELP_toeplitz_mul`: `d = toeplitz(R) · c` over `l_subfr` (at most `L_SUBFR16k`) samples,
/// scaled so the sums of the track maxima cannot saturate; `highrate` widens the headroom estimate
/// to 9x. Returns the shift `j` applied to `d` (its exponent).
pub fn e_acelp_toeplitz_mul(
    r: &[i16],
    c: &[i16],
    d: &mut [i16],
    l_subfr: i16,
    highrate: i16,
) -> i16 {
    const STEP: usize = 4;
    let mut y32 = [0i32; L_SUBFR16K as usize];
    let l_subfr_usize = l_subfr.max(0) as usize;

    // first keep the result on 32 bits and find absolute maximum
    let mut l_tot = l_deposit_l(1);

    for k in 0..STEP {
        let mut l_maxloc = l_deposit_l(0);
        let mut i = k;
        while i < l_subfr_usize {
            let mut s = l_mult(r[i], c[0]);
            let mut j = 1;
            while j < i {
                s = l_mac(s, r[i - j], c[j]);
                j += 1;
            }
            while j < l_subfr_usize {
                s = l_mac(s, r[j - i], c[j]);
                j += 1;
            }

            y32[i] = s;
            s = l_abs(s);
            l_maxloc = s.max(l_maxloc);
            i += STEP;
        }
        // tot += 3*max / 8
        l_maxloc = l_shr(l_maxloc, 2);
        // The saturation of L_tot is not an error: it only estimates the headroom.
        l_tot = l_add(l_tot, l_maxloc); // +max/4
        l_maxloc = l_shr(l_maxloc, 1);
        l_tot = l_add(l_tot, l_maxloc); // +max/8
        if highrate != 0 {
            l_tot = l_add(l_tot, l_maxloc); // +max/8
        }
        l_maxloc = l_shr(l_maxloc, 1);
        if highrate != 0 {
            l_tot = l_add(l_tot, l_maxloc); // +max/16
        }
    }

    // Find the number of right shifts to do on y32[] so that 6.0 x summation of the max of dn[] in
    // each track does not saturate; high-rate: 9.0 x. The exponent is limited to avoid overflows
    // elsewhere.
    let j = sub(norm_l(l_tot), 4 + 16).min(15 - 16); // 4 -> 16 x tot

    copy_scale_sig_32_16(&y32, d, l_subfr, j);

    j
}

/// `E_ACELP_weighted_code`: `y = code * H` (a convolution over the non-zero pulses of `code`), `H`
/// in Q`q`. `code` holds at least one pulse (the reference asserts it); with none, `y` is zero.
pub fn e_acelp_weighted_code(code: &[i16], h: &[i16], q: i16, y: &mut [i16]) {
    let mut nz = [0i16; SUBFR];

    // Collect nonzeros
    let mut n = 0;
    for (i, &value) in code[..SUBFR].iter().enumerate() {
        if value != 0 {
            nz[n] = i as i16;
            n += 1;
        }
    }
    if n == 0 {
        // The reference asserts n > 0 and reads nz[0] uninitialised; every call passes a code with
        // at least one pulse, so the in-domain answer is not defined and zeros are returned.
        set16(y, 0, L_SUBFR);
        return;
    }

    let one = shl(1, q);
    let q = sub(15, q);

    // Generate weighted code
    let j = nz[0] as usize;
    set16(y, 0, j as i16);
    for k in 0..SUBFR - j {
        let l_tmp = l_mult(code[j], h[k]);
        y[j + k] = extract_h(l_shl(l_tmp, q));
    }

    for &position in &nz[1..n] {
        let j = position as usize;
        for k in 0..SUBFR - j {
            let mut l_tmp = l_mult(y[j + k], one);
            l_tmp = l_mac(l_tmp, code[j], h[k]);
            y[j + k] = extract_h(l_shl(l_tmp, q));
        }
    }
}

/// `E_ACELP_conv`: the target `xn2` convolved with the inverse of the shaped impulse response `h2`
/// (4Q11), `cn2[k] = xn2[k] - sum(cn2[i] * h2[k - i])`.
pub fn e_acelp_conv(xn2: &[i16], h2: &[i16], cn2: &mut [i16]) {
    for k in 0..SUBFR {
        // cn2[k] = xn2[k]
        let mut l_tmp = l_mult(xn2[k], 0x800);
        for i in 0..k {
            // cn2[k] -= cn2[i] * h2[k - i]   (h2 4Q11)
            l_tmp = l_msu0(l_tmp, cn2[i], h2[k - i]);
        }
        cn2[k] = round_word(l_shl(l_tmp, 5));
    }
}

/// `E_ACELP_build_code`: build the Q9 code vector from the pulse positions `codvec` and the signs
/// `sign`, and the per-track position list `ind` (`NPMAXPT` slots per track, -1 for an unused
/// one).
pub fn e_acelp_build_code(
    nb_pulse: i16,
    codvec: &[i16],
    sign: &[i16],
    code: &mut [i16],
    ind: &mut [i16],
) {
    set16(code, 0, L_SUBFR);
    set16(ind, -1, NPMAXPT * 4);

    // use vec to store point counter
    // (NPMAXPT * track - 1 for each of the four tracks)
    let mut vec = [-1, NPMAXPT - 1, 2 * NPMAXPT - 1, 3 * NPMAXPT - 1];

    for &position in &codvec[..nb_pulse.max(0) as usize] {
        let i = position; // read pulse position
        let val = sign[i as usize]; // read sign

        let mut index = shr(i, 2); // pos of pulse (0..15)
        let track = (i & (4 - 1)) as usize; // i % 4

        let mut tmp = add(code[i as usize], ONE_Q9);
        if val <= 0 {
            tmp = sub(code[i as usize], ONE_Q9);
        }
        code[i as usize] = tmp;

        if val <= 0 {
            index = add(index, 16);
        }

        // Calculate Current Store Index (we started at -1) so we increment first
        let slot = add(vec[track], 1);
        // Save Next Store Index
        vec[track] = slot;

        ind[slot as usize] = index;
    }
}

/// `E_ACELP_setup_pulse_search_pos`: the track order of iteration `k` of the pulse search, `ipos`
/// (at least `nb_pulse + 1` entries; the 1-pulse search reads one past the last pulse).
pub fn e_acelp_setup_pulse_search_pos(config: &PulseConfig, k: i16, ipos: &mut [u8]) {
    let nb_pulse = usize::from(config.nb_pulse.max(0) as u8);

    // copy search order from hash-table
    let start = (k as usize) * 4;
    for (offset, slot) in ipos[..nb_pulse].iter_mut().enumerate() {
        // `nb_pulse + 4 * k <= 40` holds for every configuration the reference tables hold.
        *slot = E_ROM_TIPOS.get(start + offset).copied().unwrap_or(0);
    }

    // if all tracks do not have equal number of pulses
    let restpulses = i16::from(config.nb_pulse) & 3;

    if restpulses != 0 {
        match config.codetrackpos {
            TRACKPOS_FIXED_FIRST => {
                // fixed track positions, starting from left: add tracks from left
                for pulse in 0..restpulses {
                    ipos[nb_pulse - restpulses as usize + pulse as usize] = pulse as u8;
                }
                // Put the same track on the next position, because the 1-pulse search will access
                // it to determine if this could be in any track.
                ipos[nb_pulse] = ipos[nb_pulse - 1];
            }
            TRACKPOS_FIXED_EVEN => {
                // fixed track positions, odd tracks: switch order for every iteration
                let first = nb_pulse - restpulses as usize;
                // 0 for even k, 2 for odd
                ipos[first] = ((k << 1) & 2) as u8;
                // 2 for even k, 0 for odd
                ipos[first + 1] = ipos[first] ^ 2;
            }
            TRACKPOS_FIXED_TWO => {
                // two tracks instead of four: put the next track on the next position, because
                // the 1-pulse search will access it to determine if this could be in any track.
                ipos[nb_pulse] = ((u16::from(ipos[nb_pulse - 1]) + 1) & 3) as u8;
            }
            _ => {
                // one or three free track positions: copy an extra position from the table, the
                // 1-pulse search will access this
                let at = (k as usize) * 4 + nb_pulse;
                ipos[nb_pulse] = E_ROM_TIPOS.get(at).copied().unwrap_or(0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(nb_pulse: i8, codetrackpos: i8) -> PulseConfig {
        let mut config = PulseConfig::zeroed();
        config.nb_pulse = nb_pulse;
        config.codetrackpos = codetrackpos;
        config
    }

    #[test]
    fn build_code_places_signed_pulses_and_lists_them_per_track() {
        let mut sign = [0i16; SUBFR];
        sign[5] = 1;
        sign[6] = -1;
        sign[9] = 1;
        let mut code = [7i16; SUBFR];
        let mut ind = [0i16; 36];
        e_acelp_build_code(3, &[5, 6, 9], &sign, &mut code, &mut ind);
        assert_eq!(code[5], 512);
        assert_eq!(code[6], -512);
        assert_eq!(code[9], 512);
        assert_eq!(code.iter().filter(|&&c| c != 0).count(), 3);
        // pulse 5 and 9 are on track 1 (positions 1 and 2), pulse 6 on track 2 (position 1+16)
        assert_eq!(ind[9], 1);
        assert_eq!(ind[10], 2);
        assert_eq!(ind[18], 17);
        assert_eq!(ind[0], -1);
        assert_eq!(ind[27], -1);
    }

    #[test]
    fn build_code_adds_a_second_pulse_on_the_same_position() {
        let sign = [1i16; SUBFR];
        let mut code = [0i16; SUBFR];
        let mut ind = [0i16; 36];
        e_acelp_build_code(2, &[8, 8], &sign, &mut code, &mut ind);
        assert_eq!(code[8], 1024);
        assert_eq!(&ind[0..2], &[2, 2]);
    }

    #[test]
    fn pulse_search_order_for_four_pulses_is_the_table_row() {
        let mut ipos = [0u8; 37];
        e_acelp_setup_pulse_search_pos(&config(4, TRACKPOS_FIXED_FIRST), 1, &mut ipos);
        assert_eq!(&ipos[..4], &E_ROM_TIPOS[4..8]);
    }

    #[test]
    fn pulse_search_order_appends_the_rest_pulses_from_the_left() {
        let mut ipos = [9u8; 37];
        e_acelp_setup_pulse_search_pos(&config(6, TRACKPOS_FIXED_FIRST), 0, &mut ipos);
        assert_eq!(&ipos[..4], &E_ROM_TIPOS[..4]);
        assert_eq!(&ipos[4..7], &[0, 1, 1]);
    }

    #[test]
    fn pulse_search_order_alternates_the_even_tracks_with_the_iteration() {
        let mut ipos = [9u8; 37];
        e_acelp_setup_pulse_search_pos(&config(6, TRACKPOS_FIXED_EVEN), 0, &mut ipos);
        assert_eq!(&ipos[4..6], &[0, 2]);
        e_acelp_setup_pulse_search_pos(&config(6, TRACKPOS_FIXED_EVEN), 1, &mut ipos);
        assert_eq!(&ipos[4..6], &[2, 0]);
    }

    #[test]
    fn weighted_code_of_a_single_pulse_is_the_scaled_impulse_response() {
        let mut code = [0i16; SUBFR];
        code[3] = 512;
        let mut h = [0i16; SUBFR];
        for (k, value) in h.iter_mut().enumerate() {
            *value = 4096 - 10 * k as i16;
        }
        let mut y = [1i16; SUBFR];
        e_acelp_weighted_code(&code, &h, 12, &mut y);
        assert!(y[..3].iter().all(|&v| v == 0));
        // 512 (Q9) * h (Q12) -> Q9: h / 8 for Q = 12
        assert_eq!(y[3], 512);
        assert_eq!(y[4], ((512i32 * (4096 - 10) * 2) >> 13) as i16);
    }

    #[test]
    fn conv_of_a_zero_response_is_the_scaled_target() {
        let mut xn2 = [0i16; SUBFR];
        xn2[0] = 1000;
        xn2[10] = -2000;
        let h2 = [0i16; SUBFR];
        let mut cn2 = [5i16; SUBFR];
        e_acelp_conv(&xn2, &h2, &mut cn2);
        // round(xn2 * 0x800 * 2 << 5 >> 16) = xn2 * 2^(1+11+5-16) = 2 * xn2
        assert_eq!(cn2[0], 2000);
        assert_eq!(cn2[10], -4000);
        assert_eq!(cn2[11], 0);
    }

    #[test]
    fn toeplitz_product_of_an_impulse_is_the_scaled_first_column() {
        let mut r = [0i16; SUBFR];
        r[0] = 8000;
        r[1] = 4000;
        let mut c = [0i16; SUBFR];
        c[0] = 1;
        let mut d = [0i16; SUBFR];
        let exponent = e_acelp_toeplitz_mul(&r, &c, &mut d, 64, 0);
        // y32 = [16000, 8000, 0, ...]; the headroom sum is 1 + 4000 + 2000 + 2000 + 1000 = 9001,
        // norm_l(9001) = 17, so the shift is 17 - 20 = -3 (below the cap of -1)
        assert_eq!(exponent, -3);
        assert_eq!(d[0], 2000);
        assert_eq!(d[1], 1000);
        assert_eq!(d[2], 0);
    }
}
