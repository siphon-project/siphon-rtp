//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the FB TBE encoder (`fb_tbe_enc_fx`), the 14 (resp. 15.5)
//! to 20 kHz band's gain index against the FB excitation of the SWB part (TS 26.445 §5.2.3.1.5).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

use crate::evs::cnst::{FB_TBE, IND_FB_SLOPE, L_FRAME16K, L_FRAME48K, MODE2};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::math_op::isqrt_lc;
use crate::evs::com::swb_tbe_com::elliptic_bpf_48k_generic;
use crate::evs::com::tools::{copy_scale_sig, set16, sum2_mod};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::FULL_BAND_BPF_2_FX;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_shl, l_shr, l_sub, norm_l,
    norm_s, shl, shr, sub,
};

const FRAME: usize = L_FRAME48K as usize;

/// `Sample_Delay_HP` = `NS2SA(48000, ACELP_LOOK_NS + DELAY_FD_BWE_ENC_12k8_NS +
/// DELAY_FIR_RESAMPL_NS) - L_FRAME48k/2` (the length of `old_input_fhb_fx`).
const SAMPLE_DELAY_HP: usize = 93;

/// `fb_tbe_enc_fx`: derive the FB gain index from the 48 kHz input `new_input` (960 samples) and the
/// FB excitation `fb_exc` (320 samples, Q`q_fb_exc`) and store it (`idx_gain` in MODE2, else the
/// `IND_FB_SLOPE` indice of 4 bits).
pub fn fb_tbe_enc(st: &mut EncoderState, new_input: &[i16], fb_exc: &[i16], q_fb_exc: i16) {
    let mut tmp_vec = [0i16; FRAME];
    let mut input_fhb = [0i16; FRAME];

    let mut s_max_value: i16 = 0;
    for &sample in &new_input[..FRAME] {
        s_max_value = s_max_value.max(abs_s(sample));
    }
    let mut exp_temp = norm_s(s_max_value);
    if s_max_value == 0 {
        exp_temp = 15;
    }
    exp_temp = sub(exp_temp, 1);

    copy_scale_sig(new_input, &mut input_fhb, L_FRAME48K, exp_temp);

    elliptic_bpf_48k_generic(
        &input_fhb,
        &mut exp_temp,
        &mut tmp_vec,
        &mut st.elliptic_bpf_2_48k_mem,
        &mut st.elliptic_bpf_2_48k_mem_fx_q,
        &FULL_BAND_BPF_2_FX,
    );
    let sample_delay_hp = SAMPLE_DELAY_HP;

    if sub(st.last_extl, FB_TBE) != 0 {
        set16(&mut st.old_input_fhb, 0, sample_delay_hp as i16);
        st.old_input_fhb_fx_q = 0;
        // The reference clears only L_FRAME16k (320) of the 960 samples, not the whole vector.
        set16(&mut tmp_vec, 0, L_FRAME16K);
    }
    // Copy_Scale_sig( old, old, ... ) rescales in place, element by element.
    let previous = st.old_input_fhb;
    copy_scale_sig(
        &previous,
        &mut st.old_input_fhb,
        sample_delay_hp as i16,
        sub(exp_temp, st.old_input_fhb_fx_q),
    );
    st.old_input_fhb_fx_q = exp_temp;
    input_fhb[..sample_delay_hp].copy_from_slice(&st.old_input_fhb);
    input_fhb[sample_delay_hp..].copy_from_slice(&tmp_vec[..FRAME - sample_delay_hp]);
    st.old_input_fhb
        .copy_from_slice(&tmp_vec[FRAME - sample_delay_hp..]);

    let mut temp2 = sum2_mod(&input_fhb, L_FRAME48K / 2); // Q11
    temp2 = l_add(
        temp2,
        l_shl(
            st.prev_fb_energy,
            sub(sub(add(exp_temp, exp_temp), 6), st.prev_fb_energy_fx_q),
        ),
    ); // Q11
    st.prev_fb_energy = sum2_mod(&input_fhb[FRAME / 2..], L_FRAME48K / 2); // Q11
    st.prev_fb_energy_fx_q = sub(add(exp_temp, exp_temp), 6);
    let fb_exc_energy = sum2_mod(fb_exc, L_FRAME16K); // Q(2*Q_fb_exc+1 -7)

    // ratio = sqrt( temp2 / fb_exc_energy )
    let mut l_tmp = temp2.max(1); // Q6
    let mut exp = norm_l(l_tmp);
    let mut tmp = extract_h(l_shl(l_tmp, exp));
    exp = sub(sub(31, sub(add(exp_temp, exp_temp), 8)), exp); // in Q15 (L_tmp in Q6)

    let mut exp2 = norm_l(fb_exc_energy);
    let mut tmp2 = extract_h(l_shl(fb_exc_energy, exp2));
    let tmp1 = sub(add(q_fb_exc, q_fb_exc), 8); // 1 - 9
    exp2 = sub(sub(31, tmp1), exp2); // in Q15 (L_tmp in Q6)

    exp = sub(exp2, exp); // denormalize and subtract
    if sub(tmp2, tmp) > 0 {
        tmp2 = shr(tmp2, 1);
        exp = add(exp, 1);
    }
    if tmp != 0 {
        tmp = div_s(tmp2, tmp);
        l_tmp = l_deposit_h(tmp);
        l_tmp = isqrt_lc(l_tmp, &mut exp); // Q(31-exp)
        l_tmp = l_shr(l_tmp, sub(31, exp)).max(1); // Q0
    } else {
        l_tmp = 0;
    }

    // idxGain = (short)( log2_f( ratio ) + 0.5f ), limited to 0..15
    let mut ratio: i16 = 0;
    let mut idx_gain: i16;
    if l_sub(l_tmp, 32768) >= 0 {
        idx_gain = 15;
    } else {
        ratio = extract_l(l_tmp);
        let exp_norm = norm_s(ratio);
        idx_gain = sub(14, exp_norm);
        idx_gain = idx_gain.max(0);
    }
    if sub(idx_gain, 2) > 0
        && sub(idx_gain, 15) < 0
        && sub(
            ratio,
            add(shl(2, sub(idx_gain, 1)), shl(2, sub(idx_gain, 2))),
        ) > 0
    {
        idx_gain = add(idx_gain, 1);
    }

    if sub(st.codec_mode, MODE2) == 0 {
        st.idx_gain = idx_gain;
    } else {
        push_indice(st, IND_FB_SLOPE, idx_gain as u16, 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_delay_matches_the_history_buffer() {
        let st = EncoderState::zeroed();
        assert_eq!(st.old_input_fhb.len(), SAMPLE_DELAY_HP);
    }

    #[test]
    fn a_silent_first_frame_pushes_a_four_bit_slope_index() {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        let silence = [0i16; FRAME];
        let excitation = [100i16; L_FRAME16K as usize];
        fb_tbe_enc(&mut st, &silence, &excitation, 20);
        let pushed = st.ind_list.iter().filter(|slot| slot.nb_bits == 4).count();
        assert_eq!(pushed, 1);
    }
}
