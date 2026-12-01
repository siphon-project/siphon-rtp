//! TS 26.442 `lib_enc/find_wsp_fx.c`: weighted speech (formula from AMR-WB).

use crate::evs::cnst::M;
use crate::evs::com::deemph::deemph;
use crate::evs::com::residu::residu3;
use crate::evs::com::weight_a::weight_a_subfr;

/// `find_wsp`: weighted speech `wsp[0..l_frame + lookahead]` from the speech frame
/// `speech[speech_at..]` (with its `M` samples of history before `speech_at`) and the
/// unquantised LP filters `az` (Q12, one per subframe). `aw` receives the weighted filters
/// (`gamma`), `mem_wsp` is the W(z) denominator memory and `preemph_fac` the pre-emphasis factor
/// (Q15).
pub fn find_wsp(
    az: &[i16],
    speech: &[i16],
    speech_at: usize,
    wsp: &mut [i16],
    mem_wsp: &mut i16,
    preemph_fac: i16,
    l_frame: i16,
    lookahead: i16,
    l_subfr: i16,
    aw: &mut [i16],
    gamma: i16,
    nb_subfr: i16,
) {
    let order_plus_one = (M + 1) as usize;

    // Compute weighted A(z) unquantized for subframes
    weight_a_subfr(nb_subfr, az, aw, gamma, M);

    // Compute weighted speech for all subframes
    let mut p_az = 0;
    let mut i_subfr: i16 = 0;
    while i_subfr < l_frame {
        let at = i_subfr as usize;
        residu3(
            &aw[p_az..],
            speech,
            speech_at + at,
            &mut wsp[at..],
            l_subfr,
            0,
        );
        p_az += order_plus_one;
        i_subfr = i_subfr.wrapping_add(l_subfr);
    }
    p_az -= order_plus_one;

    // Weighted speech computation is extended on look-ahead
    deemph(wsp, preemph_fac, l_frame, mem_wsp); // use Deemph2 to prevent saturation

    if lookahead != 0 {
        let frame = l_frame as usize;
        residu3(
            &aw[p_az..],
            speech,
            speech_at + frame,
            &mut wsp[frame..],
            lookahead,
            0,
        );
        let mut wtmp = *mem_wsp;
        deemph(&mut wsp[frame..], preemph_fac, lookahead, &mut wtmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_filter_passes_the_speech_through_the_deemphasis() {
        // A(z) = 1 in every subframe: the weighting leaves it, the residual is the speech.
        let mut az = [0i16; 4 * 17];
        for filter in az.chunks_mut(17) {
            filter[0] = 4096;
        }
        let mut aw = [0i16; 4 * 17];
        let mut speech = [0i16; 16 + 256 + 32];
        for (i, value) in speech.iter_mut().enumerate().skip(16) {
            *value = ((i * 37) % 200) as i16 - 100;
        }
        let mut wsp = [0i16; 256 + 32];
        let mut mem = 0;
        find_wsp(
            &az, &speech, 16, &mut wsp, &mut mem, 0, 256, 32, 64, &mut aw, 29491, 4,
        );
        // With preemph_fac 0 the de-emphasis is the identity on the residual.
        assert_eq!(&wsp[..4], &speech[16..20]);
        assert_eq!(&wsp[256..260], &speech[16 + 256..16 + 260]);
        assert_eq!(mem, wsp[255]);
    }
}
