//! TS 26.442 `lib_enc/stat_noise_uv_enc_fx.c`: the encoder side of the stationary noise
//! modification of unvoiced and inactive frames (`stat_noise_uv_enc_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::cnst::{ACELP_9K60, INACTIVE, IND_NOISINESS, NB, UNVOICED};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::stat_noise_uv_mod::stat_noise_uv_mod;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, div_s, extract_h, l_shl, l_sub, norm_l, shr, sub};

/// `stat_noise_uv_enc_fx`: write the 5-bit noisiness parameter of an unvoiced frame (or an
/// inactive one at up to 9.6 kbit/s) from the LP prediction errors `l_eps_p` (`epsP[2]` in
/// `l_eps_p[0]`, `epsP[16]` in `l_eps_p[1]`), then modify the excitation `exc2` (Q`q_new`) and
/// write the smoothed LP coefficients to `aq`.
#[allow(clippy::too_many_arguments)]
pub fn stat_noise_uv_enc(
    st: &mut EncoderState,
    coder_type: i16,
    l_eps_p: &[i32],
    isp_new: &[i16],
    isp_mid: &[i16],
    aq: &mut [i16],
    exc2: &mut [i16],
    q_new: i16,
) {
    let mut noisiness: i16 = 0;

    if sub(coder_type, UNVOICED) == 0
        || (sub(coder_type, INACTIVE) == 0 && l_sub(st.core_brate, i32::from(ACELP_9K60)) <= 0)
    {
        // Calculate and write the noisiness parameter
        // epsP[2] is located in LepsP[0] and epsP[16] in LepsP[1]
        let expn = sub(norm_l(l_eps_p[0]), 1);
        let mut num = extract_h(l_shl(l_eps_p[0], expn)); // expn-16
        let expd = norm_l(l_eps_p[1]);
        let den = extract_h(l_shl(l_eps_p[1], expd)); // expd-16

        num = div_s(num, den); // expn-expd+15
        num = shr(num, add(sub(expn, expd), 5)); // Q10
        num = sub(num, 1024); // num - 1

        if sub(st.bwidth, NB) != 0 {
            // WB case: noisiness = (epsP[2] / epsP[16] - 1) * 2 * 32
            noisiness = shr(num, 4); // Q10  x64 -> Q0
        } else if sub(coder_type, INACTIVE) == 0 && sub(st.bwidth, NB) == 0 {
            // NB GSC case: noisiness = (epsP[2] / epsP[16] - 1) * 0.25 * 32
            noisiness = shr(num, 4 + 3); // Q10  x8 -> Q0
        } else {
            // NB case
            noisiness = shr(num, 4 + 2); // Q16  x16 -> Q0
        }

        noisiness = noisiness.max(0);
        noisiness = noisiness.min(31);

        push_indice(st, IND_NOISINESS, noisiness as u16, 5);
    }

    // Modify the stationary noise excitation signal
    let lsp_old = st.lsp_old;
    stat_noise_uv_mod(
        coder_type,
        noisiness,
        &lsp_old,
        isp_new,
        isp_mid,
        aq,
        exc2,
        q_new,
        0,
        &mut st.ge_sm,
        &mut st.uv_count,
        &mut st.act_count,
        &mut st.lspold_s,
        &mut st.noimix_seed,
        &mut st.min_alpha,
        &mut st.exc_pe,
        st.core_brate,
        st.bwidth,
        &mut st.q_stat_noise,
        &mut st.q_stat_noise_ge,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generic_frame_writes_no_noisiness_index() {
        let mut st = Box::new(EncoderState::zeroed());
        let l_eps_p = [1 << 20, 1 << 18];
        let isp = [0i16; 16];
        let mut aq = [0i16; 68];
        let mut exc2 = [0i16; 320];
        let before = st.next_ind;
        stat_noise_uv_enc(&mut st, 3, &l_eps_p, &isp, &isp, &mut aq, &mut exc2, 0);
        assert_eq!(st.next_ind, before);
    }
}
