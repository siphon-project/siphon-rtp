//! TS 26.442 `lib_enc/transition_enc_fx.c`: transition coding (TC) of the ACELP core
//! (TS 26.445 §5.2.3.1.3): the subframe in which the first glottal impulse lies, the glottal
//! codebook contribution of that subframe and the pitch search of the other subframes.

use crate::evs::cnst::{
    IND_LP_FILT_SELECT, IND_PITCH, IND_TC_IMP_GAIN, IND_TC_IMP_POS, IND_TC_IMP_SHAPE,
    IND_TC_IMP_SIGN, L_EXC_MEM, L_FRAME, L_FRAME16K, L_INTERPOL2, L_SUBFR, MODE1, NORMAL_OPERATION,
    N_GAIN_TC, PIT16K_FR1_EXTEND_9B, PIT16K_FR2_EXTEND_10B, PIT16K_FR2_EXTEND_9B,
    PIT16K_FR2_TC0_2SUBFR, PIT16K_MAX, PIT16K_MIN, PIT_FR1_8B, PIT_FR1_9B, PIT_FR2_9B, PIT_MAX,
    PIT_MIN, PIT_UP_SAMP, TC_0_0, TC_0_128, TC_0_192, TC_0_64, TRANSITION,
};
use crate::evs::com::bitstream::{
    bit_alloc_idx, bit_alloc_idx_16khz, push_indice, tc_subfr2idx, tc_subfr2idx_16khz,
};
use crate::evs::com::limit_t0::limit_t0;
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::pred_lt4::{pred_lt4, pred_lt4_tc};
use crate::evs::com::swb_tbe_com::{interp_code_4over2, interp_code_5over2, tbe_celp_exc_offset};
use crate::evs::com::tools::{conv, emaximum, root_a, root_a_over_b, set16};
use crate::evs::enc::gp_clip::gp_clip;
use crate::evs::enc::lp_exc_e::{corr_xy1, lp_filt_exc_enc};
use crate::evs::enc::pit_enc::{
    abs_pit_enc, delta_pit_enc, pit16k_q_enc, pit_q_enc, pitch_fr4,
};
use crate::evs::enc::set_impulse::set_impulse;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::updt_tar::updt_tar;
use crate::evs::rom::{
    ACB_BITS_16KHZ_TBL, ACB_BITS_TBL, INTER4_2_FX, PITCH_INTER4_2, TBL_GAIN_TRANS_TC_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, l_abs, l_mult, l_shl, l_sub, mult_r, round_word, shl, shr,
    sub,
};
use crate::itu::stl2009::l_mac0;
use crate::evs::basop::mult_32_16;

/// `x * HIBND_ACB_L_FAC` with the reference's `HIBND_ACB_L_FAC` = `5/2` written out as the C does
/// (`x*5/2`, in `int`).
const fn hibnd(x: i32) -> usize {
    (x * 5 / 2) as usize
}

/// `table[index]`, 0 past the table (a bit-allocation row no valid configuration selects).
fn at(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// Everything `transition_enc_fx` reads and writes besides the encoder state: the reference's
/// arguments, bundled so its branches can be separate functions.
struct Transition<'a> {
    core_brate: i32,
    l_frame: i16,
    coder_type: i16,
    i_subfr: i16,
    q_new: i16,
    shift: i16,
    tc_subfr: &'a mut i16,
    jopt_flag: &'a mut i16,
    position: &'a mut i16,
    voicing: &'a [i16],
    t_op: &'a [i16],
    t0: &'a mut i16,
    t0_frac: &'a mut i16,
    t0_min: &'a mut i16,
    t0_max: &'a mut i16,
    exc: &'a mut [i16],
    exc_at: usize,
    y1: &'a mut [i16],
    res: &'a [i16],
    h1: &'a [i16],
    xn: &'a [i16],
    xn2: &'a mut [i16],
    gain_pit: &'a mut i16,
    g_corr: &'a mut [i16],
    clip_gain: &'a mut i16,
    pitch_buf: &'a mut [i16],
    pt_pitch: &'a mut usize,
    bwe_exc: &'a mut [i16],
    bwe_exc_at: usize,
}

/// `transition_enc_fx`: subframe `i_subfr` of a transition frame. In the subframe of the first
/// glottal impulse `tc_enc_fx` builds the glottal codebook contribution; in the subframes before
/// it the adaptive excitation is zero; in the ones after it the pitch is searched and encoded as
/// in GENERIC mode, with the exceptions that depend on where the second impulse lies.
///
/// `exc` (with `exc_at` the index of the reference's `exc_fx[0]`, the history before it being
/// read) and `bwe_exc` (`bwe_exc_at` likewise) are the frame's excitation buffers, `pitch_buf` the
/// floating pitch values with `pt_pitch` the index of the reference's `*pt_pitch_fx`. The
/// reference's `gp_cl_fx` argument is always `st->clip_var_fx` and is used through `st`.
#[allow(clippy::too_many_arguments)]
pub fn transition_enc(
    st: &mut EncoderState,
    core_brate: i32,
    l_frame: i16,
    coder_type: i16,
    i_subfr: i16,
    tc_subfr: &mut i16,
    jopt_flag: &mut i16,
    position: &mut i16,
    voicing: &[i16],
    t_op: &[i16],
    t0: &mut i16,
    t0_frac: &mut i16,
    t0_min: &mut i16,
    t0_max: &mut i16,
    exc: &mut [i16],
    exc_at: usize,
    y1: &mut [i16],
    res: &[i16],
    h1: &[i16],
    xn: &[i16],
    xn2: &mut [i16],
    gain_pit: &mut i16,
    g_corr: &mut [i16],
    clip_gain: &mut i16,
    pitch_buf: &mut [i16],
    pt_pitch: &mut usize,
    bwe_exc: &mut [i16],
    bwe_exc_at: usize,
    q_new: i16,
    shift: i16,
) {
    let mut io = Transition {
        core_brate,
        l_frame,
        coder_type,
        i_subfr,
        q_new,
        shift,
        tc_subfr,
        jopt_flag,
        position,
        voicing,
        t_op,
        t0,
        t0_frac,
        t0_min,
        t0_max,
        exc,
        exc_at,
        y1,
        res,
        h1,
        xn,
        xn2,
        gain_pit,
        g_corr,
        clip_gain,
        pitch_buf,
        pt_pitch,
        bwe_exc,
        bwe_exc_at,
    };
    let shift_wsp = add(q_new, shift);
    let mut limit_flag: i16 = 0;

    // TC: subframe determination for glottal shape search
    //   tc_subfr == 0         - TC in 1st subframe
    //   tc_subfr == TC_0_0    - TC in 1st subframe + information about T0
    //   tc_subfr == L_SUBFR   - TC in 2nd subframe
    //   tc_subfr == 2*L_SUBFR - TC in 3rd subframe
    //   tc_subfr == 3*L_SUBFR - TC in 4th subframe
    if i_subfr == 0 {
        io.find_position();
        let mut mult_top: i16 = 1;
        if limit_flag == 0 {
            if sub(l_frame, L_FRAME) == 0 && sub(t_op[1], PIT_MIN) < 0 {
                mult_top = 2;
            }
            if sub(l_frame, L_FRAME16K) == 0 && sub(t_op[1], PIT16K_MIN) < 0 {
                mult_top = 2;
            }
        }
        (*io.t0_min, *io.t0_max) = limit_t0(
            l_frame,
            8,
            0,
            limit_flag,
            mult_top.wrapping_mul(t_op[1]),
            0,
        );
    }

    if sub(*io.tc_subfr, i_subfr) > 0 {
        // zero adaptive excitation signal construction
        io.zero_excitation(shift_wsp);
    } else if sub(*io.tc_subfr, i_subfr) == 0 {
        // glottal codebook contribution construction
        io.glottal_contribution(st, shift_wsp);
    } else if l_frame == L_FRAME {
        // other subframes -> GENERIC encoding type, standard adaptive excitation contribution;
        // exemption only when the first glottal impulse is in the 1st subframe and the second
        // one in the 2nd subframe and later
        io.following_subframe_12k8(st, &mut limit_flag);
    } else {
        // L_frame == L_FRAME16k
        io.following_subframe_16k(st, &mut limit_flag);
    }
}

impl Transition<'_> {
    fn exc_subframe(&self) -> usize {
        self.exc_at + self.i_subfr as usize
    }

    /// The position of the first glottal impulse of the frame (the maximum of the residual) and
    /// the TC subframe derived from it.
    fn find_position(&mut self) {
        let (l_frame, t_op, q_new) = (self.l_frame, self.t_op, self.q_new);
        let res = self.res;
        let mut temp = 0i32;
        if sub(*self.tc_subfr, 3 * L_SUBFR) == 0 {
            if sub(l_frame, L_FRAME) == 0 {
                *self.position = emaximum(
                    q_new,
                    &res[3 * L_SUBFR as usize..],
                    add(t_op[0], 2).min(L_SUBFR),
                    &mut temp,
                ) + 3 * L_SUBFR;
                *self.tc_subfr = 3 * L_SUBFR;
            } else {
                // L_frame == L_FRAME16k
                *self.position = emaximum(
                    q_new,
                    &res[4 * L_SUBFR as usize..],
                    add(t_op[0], 2).min(L_SUBFR),
                    &mut temp,
                ) + 4 * L_SUBFR;
                *self.tc_subfr = 4 * L_SUBFR;
            }
        } else {
            *self.position = emaximum(q_new, res, add(t_op[0], 2), &mut temp);
            if (sub(l_frame, L_FRAME) == 0 && sub(t_op[0], 2 * PIT_MIN) > 0)
                || (sub(l_frame, L_FRAME16K) == 0 && sub(t_op[0], 2 * PIT16K_MIN) > 0)
            {
                let mut exp_aver = 0i16;
                let mut exp = 0i16;
                let mut exp2 = 0i16;
                let mut temp2 = 0i32;
                let len = add(shr(t_op[0], 1), 2);
                let position_tmp = emaximum(q_new, res, len, &mut temp2);
                let mut l_sum = crate::itu::basic_ops::l_mac(1, res[0], res[0]);
                for i in 1..len as usize {
                    l_sum = l_mac0(l_sum, res[i], res[i]);
                }
                let mut aver = l_sum; // Q = 2*Q_new
                aver = root_a_over_b(
                    aver,
                    2 * q_new,
                    l_shl(i32::from(len), 15),
                    15,
                    &mut exp_aver,
                ); // Q = 31-exp_aver
                temp = root_a(temp, 0, &mut exp); // Q = 31-exp
                temp2 = root_a(temp2, 0, &mut exp2); // Q = 31-exp2
                let l_temp2 = mult_32_16(temp, 26214); // Q = 31-exp
                let l_temp1 = mult_32_16(temp, 8192); // Q = 31-exp
                if l_sub(temp2, l_shl(l_temp2, (31 - exp2) - (31 - exp))) > 0
                    && l_sub(aver, l_shl(l_temp1, (31 - exp_aver) - (31 - exp))) < 0
                {
                    *self.position = position_tmp;
                }
            }
            *self.tc_subfr = *self.position & 0x7FC0;
        }
    }

    /// `tc_subfr > i_subfr`: no adaptive excitation before the first glottal impulse.
    fn zero_excitation(&mut self, shift_wsp: i16) {
        let i_subfr = self.i_subfr as usize;
        *self.gain_pit = 0;
        *self.clip_gain = 0;
        self.g_corr[0] = 16384;
        self.g_corr[1] = add(shl(sub(shift_wsp, 1), 1), 1);
        self.g_corr[2] = -16384;
        self.g_corr[3] = shl(sub(shift_wsp, 1), 1);
        let start = self.exc_subframe();
        // set excitation for current subframe to 0
        self.exc[start..start + L_SUBFR as usize].fill(0);
        if sub(self.l_frame, L_FRAME) == 0 {
            // set past excitation buffer to 0
            let at = self.bwe_exc_at + hibnd(i_subfr as i32);
            self.bwe_exc[at..at + hibnd(L_SUBFR as i32)].fill(0);
        } else {
            let at = self.bwe_exc_at + i_subfr * 2;
            self.bwe_exc[at..at + L_SUBFR as usize * 2].fill(0);
        }
        self.y1[..L_SUBFR as usize].fill(0); // set filtered adaptive excitation to 0
        self.xn2[..L_SUBFR as usize].copy_from_slice(&self.xn[..L_SUBFR as usize]);
        *self.t0 = L_SUBFR;
        *self.t0_frac = 0;
        self.pitch_buf[*self.pt_pitch] = shl(add(shl(*self.t0, 2), *self.t0_frac), 4);
    }

    /// `tc_subfr == i_subfr`: the glottal codebook contribution of the subframe.
    fn glottal_contribution(&mut self, st: &mut EncoderState, shift_wsp: i16) {
        if sub(self.l_frame, L_FRAME) == 0 {
            // set past excitation buffer to 0
            let len = hibnd(PIT_MAX as i32);
            self.bwe_exc[self.bwe_exc_at - len..self.bwe_exc_at].fill(0);
        } else {
            let len = PIT16K_MAX as usize * 2;
            self.bwe_exc[self.bwe_exc_at - len..self.bwe_exc_at].fill(0);
        }
        tc_enc(
            st,
            self.core_brate,
            self.l_frame,
            self.i_subfr,
            self.tc_subfr,
            self.position,
            self.h1,
            self.xn,
            self.exc,
            self.exc_at,
            self.y1,
            self.t0_min,
            self.t0_max,
            self.t0,
            self.t0_frac,
            self.gain_pit,
            self.g_corr,
            self.bwe_exc,
            self.bwe_exc_at,
            self.q_new,
        );
        *self.clip_gain = gp_clip(
            self.core_brate,
            self.voicing,
            self.i_subfr,
            self.coder_type,
            self.xn,
            &mut st.clip_var,
            sub(shift_wsp, 1),
        );
        updt_tar(self.xn, self.xn2, self.y1, *self.gain_pit, L_SUBFR);
        self.pitch_buf[*self.pt_pitch] = shl(add(shl(*self.t0, 2), *self.t0_frac), 4);
        *self.jopt_flag = 1;
    }

    /// `bwe_exc[i + i_subfr*5/2] = bwe_exc[i + i_subfr*5/2 - offset]` over a subframe: the TBE
    /// excitation follows the pitch of the adaptive excitation.
    fn repeat_bwe_excitation(&mut self) {
        let offset = i32::from(tbe_celp_exc_offset(*self.t0, *self.t0_frac, self.l_frame));
        let base = self.bwe_exc_at + hibnd(i32::from(self.i_subfr));
        for i in 0..hibnd(L_SUBFR as i32) {
            self.bwe_exc[base + i] = self.bwe_exc[(base + i) - offset as usize];
        }
    }

    /// `pred_lt4` of the subframe's adaptive excitation, then [`Self::repeat_bwe_excitation`].
    fn predict_adaptive_excitation(&mut self) {
        let at = self.exc_subframe();
        pred_lt4(
            self.exc,
            at,
            *self.t0,
            *self.t0_frac,
            L_SUBFR + 1,
            &PITCH_INTER4_2,
            L_INTERPOL2,
            PIT_UP_SAMP,
        );
        self.repeat_bwe_excitation();
    }

    /// The closed-loop pitch search of the subframe, from the subframe's excitation.
    fn search_pitch(&mut self, pit_flag: i16, limit_flag: i16, t0_fr2: i16, t0_fr1: i16, l_frame: i16) {
        let at = self.exc_subframe();
        *self.t0 = pitch_fr4(
            self.exc,
            at,
            self.xn,
            self.h1,
            *self.t0_min,
            *self.t0_max,
            self.t0_frac,
            pit_flag,
            limit_flag,
            t0_fr2,
            t0_fr1,
            l_frame,
            L_SUBFR,
        );
    }

    /// `limit_T0_fx(L_frame, 8, pit_flag, limit_flag, T0, T0_frac, T0_min, T0_max)`.
    fn limit_search_range(&mut self, l_frame: i16, pit_flag: i16, limit_flag: i16, t0_frac: i16) {
        (*self.t0_min, *self.t0_max) =
            limit_t0(l_frame, 8, pit_flag, limit_flag, *self.t0, t0_frac);
    }

    /// The pitch buffer values of the subframes the pitch of this one stands for, then the pitch
    /// pointer back where it was (the reference moves `*pt_pitch_fx` back and forth).
    fn fill_pitch_buffer(&mut self, back: usize) {
        let tmp = shl(add(shl(*self.t0, 2), *self.t0_frac), 4);
        let start = *self.pt_pitch - back;
        self.pitch_buf[start..start + back].fill(tmp);
    }

    /// Subframes after the one of the first glottal impulse, 12.8 kHz core.
    #[allow(clippy::too_many_lines)]
    fn following_subframe_12k8(&mut self, st: &mut EncoderState, limit_flag: &mut i16) {
        let (i_subfr, core_brate) = (self.i_subfr, self.core_brate);
        let mut pit_start = PIT_MIN;
        *self.jopt_flag = 1;
        let mut pit_flag = if sub(sub(i_subfr, *self.tc_subfr), L_SUBFR) == 0
            || sub(sub(i_subfr, *self.tc_subfr), L_SUBFR - TC_0_0) == 0
        {
            0
        } else {
            L_SUBFR
        };

        if sub(*self.tc_subfr, TC_0_0) == 0 {
            if sub(i_subfr, L_SUBFR) == 0 {
                self.limit_search_range(L_FRAME, pit_flag, *limit_flag, 0);
            }
            pit_flag = 1;
        }

        // if tc_subfr==0, change tc_subfr corresponding to the second glot. impulse position
        if *self.tc_subfr == 0 && sub(i_subfr, L_SUBFR) == 0 {
            pit_start = if sub(PIT_MIN, *self.position) > 0 {
                sub(L_SUBFR, *self.position)
            } else {
                PIT_MIN
            };
            pit_start = pit_start.max(PIT_MIN);
            let pit_limit = add(shl(pit_start, 1), *self.position);
            self.search_pitch(pit_flag, *limit_flag, pit_start, pit_limit, L_FRAME);
            self.repeat_bwe_excitation();

            if sub(*self.t0, sub(2 * L_SUBFR, *self.position)) > 0 {
                if sub(add(*self.t0, *self.position), 3 * L_SUBFR) >= 0 {
                    *self.tc_subfr = TC_0_192;
                } else {
                    *self.tc_subfr = TC_0_128;
                }
            } else if *self.tc_subfr == 0 && sub(i_subfr, L_SUBFR) == 0 {
                *self.tc_subfr = TC_0_64;
            }
        }

        // get number of bits for pitch encoding
        let n_bits = at(
            &ACB_BITS_TBL,
            bit_alloc_idx(core_brate, TRANSITION, i_subfr, tc_subfr2idx(*self.tc_subfr)),
        );

        // Find adaptive part of excitation, encode pitch period
        let subframe_at = self.exc_subframe();
        if sub(i_subfr, L_SUBFR) == 0 && sub(*self.tc_subfr, TC_0_128) >= 0 {
            // second glottal impulse is in the 3rd or 4th subframe: build exc[] in 2nd subframe
            *self.t0 = 2 * L_SUBFR;
            *self.t0_frac = 0;
            *self.jopt_flag = 0;
            self.exc[subframe_at..=subframe_at + L_SUBFR as usize].fill(0);
            let at = self.bwe_exc_at + hibnd(i32::from(i_subfr));
            self.bwe_exc[at..at + hibnd(L_SUBFR as i32)].fill(0);
        } else if sub(i_subfr, L_SUBFR) == 0 && sub(*self.tc_subfr, TC_0_64) == 0 {
            // second glottal impulse is in the 2nd subframe: build exc[] in 2nd subframe
            if sub(add(*self.t0, *self.position), L_SUBFR) < 0 {
                *self.t0 = sub(L_SUBFR, *self.position);
                *self.t0_frac = 0;
            }
            if sub(add(*self.t0, *self.position), 2 * L_SUBFR) >= 0 {
                *self.t0 = sub(2 * L_SUBFR - 1, *self.position);
                *self.t0_frac = 2;
            }
            // find T0_min and T0_max for delta search
            self.limit_search_range(L_FRAME, pit_flag, *limit_flag, 0);
            let index = add(shl(sub(*self.t0, pit_start), 1), shr(*self.t0_frac, 1));
            push_indice(st, IND_PITCH, index as u16, n_bits);
            self.predict_adaptive_excitation();
        } else if sub(i_subfr, 2 * L_SUBFR) == 0 && sub(*self.tc_subfr, TC_0_128) == 0 {
            // second glottal impulse is in the 3rd subframe: build exc[] in 3rd subframe
            pit_start = sub(2 * L_SUBFR, *self.position);
            pit_flag = 0;
            self.search_pitch(pit_flag, *limit_flag, pit_start, 3 * L_SUBFR, L_FRAME);
            if sub(add(*self.t0, *self.position), 2 * L_SUBFR) < 0 {
                *self.t0 = sub(2 * L_SUBFR, *self.position);
                *self.t0_frac = 0;
            }
            if sub(add(*self.t0, *self.position), 3 * L_SUBFR) >= 0 {
                *self.t0 = sub(3 * L_SUBFR - 1, *self.position);
                *self.t0_frac = 2;
            }
            // find T0_min and T0_max for delta search
            self.limit_search_range(L_FRAME, pit_flag, *limit_flag, 0);
            let index = add(shl(sub(*self.t0, pit_start), 1), shr(*self.t0_frac, 1));
            push_indice(st, IND_PITCH, index as u16, n_bits);
            self.predict_adaptive_excitation();
        } else if sub(i_subfr, 2 * L_SUBFR) == 0 && sub(*self.tc_subfr, TC_0_192) == 0 {
            // second glottal impulse is in the 4th subframe: build exc[] in 3rd subframe
            *self.t0 = 4 * L_SUBFR;
            *self.t0_frac = 0;
            *self.jopt_flag = 0;
            self.exc[subframe_at..=subframe_at + L_SUBFR as usize].fill(0);
            let at = self.bwe_exc_at + hibnd(i32::from(i_subfr));
            self.bwe_exc[at..at + hibnd(L_SUBFR as i32)].fill(0);
        } else if sub(i_subfr, 3 * L_SUBFR) == 0 && sub(*self.tc_subfr, TC_0_192) == 0 {
            // second glottal impulse is in the 4th subframe: build exc[] in 4th subframe
            pit_flag = 0;
            self.search_pitch(pit_flag, *limit_flag, PIT_MIN, PIT_FR1_8B, L_FRAME);
            if sub(add(*self.t0, *self.position), 3 * L_SUBFR) < 0 {
                *self.t0 = sub(3 * L_SUBFR, *self.position);
                *self.t0_frac = 0;
            }
            pit_start = sub(3 * L_SUBFR, *self.position);
            let pit_limit = sub(2 * L_FRAME - PIT_MAX - 2, shl(*self.position, 1));
            let index;
            if sub(*self.t0, pit_limit) < 0 {
                index = add(shl(sub(*self.t0, pit_start), 1), shr(*self.t0_frac, 1));
            } else {
                index = add(sub(*self.t0, pit_limit), shl(sub(pit_limit, pit_start), 1));
                *self.t0_frac = 0;
            }
            push_indice(st, IND_PITCH, index as u16, n_bits);
            self.predict_adaptive_excitation();
        } else if sub(i_subfr, 3 * L_SUBFR) == 0 && sub(*self.tc_subfr, TC_0_128) == 0 {
            // second glottal impulse in the 3rd subframe: build exc[] in 4th subframe
            pit_flag = L_SUBFR;
            self.search_pitch(pit_flag, *limit_flag, PIT_MIN, PIT_FR1_8B, L_FRAME);
            let index = delta_pit_enc(2, *self.t0, *self.t0_frac, *self.t0_min);
            push_indice(st, IND_PITCH, index as u16, n_bits);
            self.predict_adaptive_excitation();
        } else {
            // first glottal impulse is NOT in the 1st subframe, or two impulses are in the 1st
            // subframe
            if sub(n_bits, 8) == 0 || sub(n_bits, 5) == 0 {
                if !(*self.tc_subfr == 0 && sub(i_subfr, L_SUBFR) == 0) {
                    self.search_pitch(pit_flag, *limit_flag, PIT_MIN, PIT_FR1_8B, L_FRAME);
                }
            } else {
                self.search_pitch(pit_flag, *limit_flag, PIT_FR2_9B, PIT_FR1_9B, L_FRAME);
            }
            pit_q_enc(
                st,
                0,
                n_bits,
                8,
                pit_flag,
                *limit_flag,
                *self.t0,
                *self.t0_frac,
                self.t0_min,
                self.t0_max,
            );
            self.predict_adaptive_excitation();
        }

        // gain clipping test to avoid unstable synthesis, LP filtering of the adaptive excitation
        // (if non-zero), codebook target computation
        if *self.jopt_flag == 0 {
            self.xn2[..L_SUBFR as usize].copy_from_slice(&self.xn[..L_SUBFR as usize]);
            self.g_corr[..4].fill(0);
            *self.clip_gain = 0;
        } else {
            *self.clip_gain = gp_clip(
                core_brate,
                self.voicing,
                i_subfr,
                self.coder_type,
                self.xn,
                &mut st.clip_var,
                self.q_new + self.shift - 1,
            );
            self.filter_adaptive_excitation(st);
        }

        self.pitch_buf[*self.pt_pitch] = shl(add(shl(*self.t0, 2), *self.t0_frac), 4);

        // fill the pitch buffer - needed for post-processing
        let tc = *self.tc_subfr;
        if tc >= 2 * L_SUBFR && i_subfr == 3 * L_SUBFR {
            self.fill_pitch_buffer(3);
        } else if tc == L_SUBFR && i_subfr == 2 * L_SUBFR {
            self.fill_pitch_buffer(2);
        } else if tc == TC_0_64 && i_subfr == L_SUBFR {
            self.fill_pitch_buffer(1);
        } else if tc == TC_0_128 && i_subfr == 2 * L_SUBFR {
            self.fill_pitch_buffer(2);
        } else if tc == TC_0_192 && i_subfr == 3 * L_SUBFR {
            self.fill_pitch_buffer(3);
        }
    }

    /// `lp_filt_exc_enc_fx` of the subframe (and its filter selection bit).
    fn filter_adaptive_excitation(&mut self, st: &mut EncoderState) {
        let mut lp_flag = 0i16;
        let lp_select = lp_filt_exc_enc(
            MODE1,
            self.core_brate,
            0,
            self.coder_type,
            self.i_subfr,
            self.exc,
            self.exc_at,
            self.h1,
            self.xn,
            self.y1,
            self.xn2,
            L_SUBFR,
            self.l_frame,
            self.g_corr,
            *self.clip_gain,
            self.gain_pit,
            &mut lp_flag,
        );
        if sub(lp_flag, NORMAL_OPERATION) == 0 {
            push_indice(st, IND_LP_FILT_SELECT, lp_select as u16, 1);
        }
    }

    /// Subframes after the one of the first glottal impulse, 16 kHz core.
    #[allow(clippy::too_many_lines)]
    fn following_subframe_16k(&mut self, st: &mut EncoderState, limit_flag: &mut i16) {
        let (i_subfr, core_brate, l_frame) = (self.i_subfr, self.core_brate, self.l_frame);
        if sub(i_subfr, 2 * L_SUBFR) >= 0 {
            *limit_flag = 1;
        }
        if sub(i_subfr, 2 * L_SUBFR) <= 0 {
            if sub(i_subfr, 2 * L_SUBFR) < 0 {
                let mut mult_top: i16 = 1;
                if sub(self.t_op[0], PIT16K_MIN) < 0 {
                    mult_top = 2;
                }
                // TC0 second subfr.
                (*self.t0_min, *self.t0_max) = limit_t0(
                    L_FRAME16K,
                    8,
                    0,
                    *limit_flag,
                    mult_top.wrapping_mul(self.t_op[0]),
                    0,
                );
            } else {
                // TC0 third subfr., or TC64 third subfr.
                (*self.t0_min, *self.t0_max) =
                    limit_t0(L_FRAME16K, 8, 0, *limit_flag, self.t_op[1], 0);
            }
        }

        // get number of bits for pitch encoding
        let n_bits = at(
            &ACB_BITS_16KHZ_TBL,
            bit_alloc_idx_16khz(
                core_brate,
                self.coder_type,
                i_subfr,
                tc_subfr2idx_16khz(*self.tc_subfr),
            ),
        );

        // Find adaptive part of excitation, encode pitch period
        if sub(n_bits, 10) == 0 {
            self.search_pitch(0, *limit_flag, PIT16K_FR2_EXTEND_10B, PIT16K_MAX, l_frame);
            pit16k_q_enc(
                st,
                n_bits,
                *limit_flag,
                *self.t0,
                *self.t0_frac,
                self.t0_min,
                self.t0_max,
            );
        } else if sub(n_bits, 8) == 0 {
            // tc_subfr==0 && i_subfr==L_SUBFR: the pitch range is encoded absolutely with 8 bits
            //   PIT16k_MIN  to PIT16k_FR2_TC0_2SUBFR-1 resolution 1/4 (frac = 0,1,2 or 3)
            //   PIT16k_FR2_TC0_2SUBFR to 2*L_SUBFR     resolution 1/2 (frac = 0 or 2)
            self.search_pitch(0, *limit_flag, PIT16K_FR2_TC0_2SUBFR, 2 * L_SUBFR, l_frame);
            if sub(*self.t0_max, 2 * L_SUBFR) > 0 {
                *self.t0 = 2 * L_SUBFR;
                *self.t0_frac = 0;
            }
            let index = if sub(*self.t0, PIT16K_FR2_TC0_2SUBFR) < 0 {
                add(shl(*self.t0, 2), sub(*self.t0_frac, PIT16K_MIN * 4))
            } else {
                add(
                    sub(
                        add(shl(*self.t0, 1), shr(*self.t0_frac, 1)),
                        PIT16K_FR2_TC0_2SUBFR * 2,
                    ),
                    (PIT16K_FR2_TC0_2SUBFR - PIT16K_MIN) * 4,
                )
            };
            push_indice(st, IND_PITCH, index as u16, n_bits);
        } else if sub(n_bits, 6) == 0 {
            self.search_pitch(
                L_SUBFR,
                *limit_flag,
                PIT16K_FR2_EXTEND_9B,
                PIT16K_FR1_EXTEND_9B,
                l_frame,
            );
            let index = delta_pit_enc(4, *self.t0, *self.t0_frac, *self.t0_min);
            push_indice(st, IND_PITCH, index as u16, n_bits);
        }
        if sub(n_bits, 6) == 0 {
            let frac = *self.t0_frac;
            self.limit_search_range(L_FRAME16K, L_SUBFR, *limit_flag, frac);
        }

        // gain clipping test to avoid unstable synthesis, LP filtering of the adaptive
        // excitation, codebook target computation
        if sub(i_subfr, L_SUBFR) == 0 && sub(*self.t0, 2 * L_SUBFR) == 0 {
            *self.gain_pit = 0;
            *self.clip_gain = 0;
            self.g_corr[0] = 0;
            self.g_corr[1] = 0;
            *self.jopt_flag = 0;
            let start = self.exc_subframe();
            // set excitation for current subframe to 0
            self.exc[start..=start + L_SUBFR as usize].fill(0);
            // this bit is actually not needed
            push_indice(st, IND_LP_FILT_SELECT, 0, 1);
            // target vector for codebook search
            self.xn2[..L_SUBFR as usize].copy_from_slice(&self.xn[..L_SUBFR as usize]);
            // set filtered adaptive excitation to 0
            set16(self.y1, 0, L_SUBFR);
            let at = self.bwe_exc_at + i_subfr as usize * 2;
            self.bwe_exc[at..at + L_SUBFR as usize * 2].fill(0);
        } else {
            let at = self.exc_subframe();
            pred_lt4(
                self.exc,
                at,
                *self.t0,
                *self.t0_frac,
                L_SUBFR + 1,
                &PITCH_INTER4_2,
                L_INTERPOL2,
                PIT_UP_SAMP,
            );
            let mut tmp = crate::itu::basic_ops::extract_l(l_mult(*self.t0_frac, 32)); // Q8, 0.25 in Q7
            tmp = add(512, tmp); // Q8; 2 in Q8
            tmp = mult_r(tmp, 256); // Q16->Q0; 2 in Q7
            let mut tmp1 = sub(*self.t0, 2); // Q0
            tmp1 = shl(tmp1, 1); // Q0
            let offset = add(tmp, tmp1) as usize; // Q0
            let base = self.bwe_exc_at + i_subfr as usize * 2;
            for i in 0..L_SUBFR as usize * 2 {
                self.bwe_exc[base + i] = self.bwe_exc[base + i + 4 - offset];
            }
            *self.clip_gain = gp_clip(
                core_brate,
                self.voicing,
                i_subfr,
                self.coder_type,
                self.xn,
                &mut st.clip_var,
                self.q_new,
            );
            self.filter_adaptive_excitation(st);
            *self.jopt_flag = 1;
        }

        let tmp = shl(add(shl(*self.t0, 2), *self.t0_frac), 4);
        self.pitch_buf[*self.pt_pitch] = tmp;

        // fill the pitch buffer - needed for post-processing
        if sub(sub(i_subfr, *self.tc_subfr), L_SUBFR) == 0
            || (*self.tc_subfr == 0 && sub(i_subfr, 2 * L_SUBFR) == 0)
        {
            let index = shr(i_subfr, 6) as usize;
            let start = *self.pt_pitch - index;
            self.pitch_buf[start..start + index].fill(tmp);
        }
    }
}

/// `tc_enc_fx`: the glottal codebook contribution of the transition subframe (`exc` with
/// `exc_at` the index of the reference's `exc_fx[0]`): closed-loop pitch search, glottal impulse
/// search, quantisation of its gain, adaptive search of a second impulse in the subframe and the
/// encoding of the parameters.
///
/// ```text
///           |----|             |----|                                      xn
///  imp_pos->||   |  imp_shape->| g1 |                                       |
///           | |  |             | g2 |     ----   exc  |---|  y1   ----      |
///           |  | |-------------|    |----|gain|-------| h |------|gain|----(-)---> xn2
///           |   ||             | gn |     ----        |---|       ----
///           |----|             |----|
///          codebook          excitation gain_trans    h_orig     gain_pit
/// ```
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn tc_enc(
    st: &mut EncoderState,
    core_brate: i32,
    l_frame: i16,
    i_subfr: i16,
    tc_subfr: &mut i16,
    position: &mut i16,
    h1: &[i16],
    xn: &[i16],
    exc: &mut [i16],
    exc_at: usize,
    yy1: &mut [i16],
    t0_min: &mut i16,
    t0_max: &mut i16,
    t0: &mut i16,
    t0_frac: &mut i16,
    gain_pit: &mut i16,
    g_corr: &mut [i16],
    bwe_exc: &mut [i16],
    bwe_exc_at: usize,
    q_new: i16,
) {
    let subframe = exc_at + i_subfr as usize;
    let mut imp_shape = 0i16;
    let mut imp_pos = sub(*position, i_subfr);
    let mut h1_tmp = [0i16; L_SUBFR as usize];
    h1_tmp.copy_from_slice(&h1[..L_SUBFR as usize]);
    let mut gain_trans32 = 0i32;

    // get number of bits for pitch encoding
    let n_bits = if sub(l_frame, L_FRAME) == 0 {
        at(
            &ACB_BITS_TBL,
            bit_alloc_idx(core_brate, TRANSITION, i_subfr, tc_subfr2idx(*tc_subfr)),
        )
    } else {
        // L_frame == L_FRAME16k
        at(
            &ACB_BITS_16KHZ_TBL,
            bit_alloc_idx_16khz(
                core_brate,
                TRANSITION,
                i_subfr,
                tc_subfr2idx_16khz(*tc_subfr),
            ),
        )
    };

    // Closed loop pitch search
    *t0_frac = 0;
    if sub(l_frame, L_FRAME) == 0 {
        if sub(*t0_min, L_SUBFR) <= 0 || sub(*tc_subfr, 3 * L_SUBFR) == 0 {
            let (t0_fr2, t0_fr1) = if sub(n_bits, 9) == 0 {
                (PIT_FR2_9B, PIT_FR1_9B)
            } else if sub(n_bits, 6) == 0 {
                (PIT_MIN, L_SUBFR)
            } else {
                (PIT_MAX, PIT_MIN)
            };
            *t0 = pitch_fr4(
                exc, subframe, xn, h1, *t0_min, *t0_max, t0_frac, 0, 0, t0_fr2, t0_fr1, L_FRAME,
                L_SUBFR,
            );
        } else {
            *t0 = L_SUBFR;
        }
        if sub(*tc_subfr, L_SUBFR) == 0 && sub(*t0, L_SUBFR) < 0 {
            *t0 = L_SUBFR;
        }
    } else {
        // L_frame == L_FRAME16k
        if sub(n_bits, 10) == 0 {
            *t0 = pitch_fr4(
                exc,
                subframe,
                xn,
                h1,
                *t0_min,
                *t0_max,
                t0_frac,
                0,
                1,
                PIT16K_FR2_EXTEND_10B,
                PIT16K_MAX,
                L_FRAME16K,
                L_SUBFR,
            );
        } else if sub(n_bits, 6) == 0 {
            *t0 = pitch_fr4(
                exc,
                subframe,
                xn,
                h1,
                *t0_min,
                *t0_max,
                t0_frac,
                0,
                0,
                PIT16K_MIN,
                L_SUBFR,
                L_FRAME16K,
                L_SUBFR,
            );
            if *t0 > L_SUBFR {
                *t0 = L_SUBFR;
                *t0_frac = 0;
            }
        }
    }

    if i_subfr == 0
        && sub(l_frame, L_FRAME) == 0
        && (sub(*t0, L_SUBFR) < 0 || sub(*tc_subfr, 3 * L_SUBFR) == 0)
    {
        *tc_subfr = TC_0_0;
    }

    // Builds glottal codebook contribution
    set_impulse(
        xn,
        &h1_tmp,
        &mut exc[subframe..],
        yy1,
        &mut imp_shape,
        &mut imp_pos,
        &mut gain_trans32,
        q_new,
    );

    // quantize gain_trans and scale glottal codebook contribution
    let mut pitch_index = 0i16;
    let mut pitch_sign = 0i16;
    gain_trans_enc(
        gain_trans32,
        &mut exc[subframe..subframe + L_SUBFR as usize],
        &mut pitch_index,
        &mut pitch_sign,
        q_new,
    );
    set16(&mut exc[exc_at - L_EXC_MEM as usize..], 0, L_EXC_MEM);

    // adapt. search of the second impulse in the same subframe (when appears)
    pred_lt4_tc(exc, exc_at, *t0, *t0_frac, &INTER4_2_FX, imp_pos, i_subfr);
    if sub(l_frame, L_FRAME) == 0 {
        let at = bwe_exc_at + hibnd(i32::from(i_subfr));
        interp_code_5over2(&exc[subframe..], &mut bwe_exc[at..], L_SUBFR);
    } else {
        let at = bwe_exc_at + i_subfr as usize * 2;
        interp_code_4over2(&exc[subframe..], &mut bwe_exc[at..], L_SUBFR);
    }

    // compute glottal-shape codebook excitation
    conv(&exc[subframe..], h1, yy1, L_SUBFR);
    *gain_pit = corr_xy1(xn, yy1, g_corr, L_SUBFR, false);

    // Encode parameters and write indices
    if sub(l_frame, L_FRAME) == 0 {
        if (i_subfr != 0 || sub(*tc_subfr, TC_0_0) == 0) && sub(*tc_subfr, L_SUBFR) != 0 {
            if sub(*t0, L_SUBFR) >= 0 && sub(*tc_subfr, 3 * L_SUBFR) != 0 {
                push_indice(st, IND_PITCH, 0, n_bits);
            } else if sub(*tc_subfr, 3 * L_SUBFR) == 0 {
                let index = if sub(n_bits, 9) == 0 {
                    abs_pit_enc(4, 0, *t0, *t0_frac)
                } else {
                    abs_pit_enc(2, 0, *t0, *t0_frac)
                };
                push_indice(st, IND_PITCH, index as u16, n_bits);
                (*t0_min, *t0_max) = limit_t0(L_FRAME, 8, 0, 0, *t0, 0);
            } else if sub(n_bits, 6) == 0 {
                let index = delta_pit_enc(2, *t0, *t0_frac, PIT_MIN - 1);
                push_indice(st, IND_PITCH, index as u16, n_bits);
            } else {
                let index = delta_pit_enc(0, *t0, *t0_frac, PIT_MIN - 1);
                push_indice(st, IND_PITCH, index as u16, n_bits);
            }
        }
    } else {
        // L_frame == L_FRAME16k
        if sub(n_bits, 10) == 0 {
            pit16k_q_enc(st, n_bits, 1, *t0, *t0_frac, t0_min, t0_max);
        } else if sub(n_bits, 6) == 0 {
            let index = add(shl(sub(*t0, PIT16K_MIN), 1), shr(*t0_frac, 1));
            push_indice(st, IND_PITCH, index as u16, n_bits);
        }
    }

    push_indice(st, IND_TC_IMP_SHAPE, imp_shape as u16, 3);
    push_indice(st, IND_TC_IMP_POS, imp_pos as u16, 6);
    push_indice(st, IND_TC_IMP_SIGN, pitch_sign as u16, 1);
    push_indice(st, IND_TC_IMP_GAIN, pitch_index as u16, 3);
    *position = add(imp_pos, i_subfr);
}

/// `gain_trans_enc_fx`: quantise the transition gain `gain_trans32` (Q7) of the glottal impulses
/// with the scalar quantiser `TBL_GAIN_TRANS_TC_FX` and gain the glottal codebook contribution
/// `exc` (Q13 on entry, Q`q_new` times the gain on exit) with it.
fn gain_trans_enc(
    gain_trans32: i32,
    exc: &mut [i16],
    quant_index: &mut i16,
    quant_sign: &mut i16,
    q_new: i16,
) {
    let mut istart: i16 = 0;
    let mut imax: i16 = 4;
    let mut gscale: i16 = 7;
    let mut gain_trans = extract_h(l_shl(gain_trans32, 16)); // Q7
    if l_sub(l_abs(gain_trans32), 29862) > 0 {
        gain_trans = extract_h(l_shl(gain_trans32, 16 - 3)); // Q4
        istart = 4;
        imax = N_GAIN_TC - 1;
        gscale = 4;
    }

    let mut tmp16 = shr(gain_trans, 16);
    *quant_sign = add(1, tmp16);
    tmp16 |= 1; // Keep sign
    gain_trans = abs_s(gain_trans);

    *quant_index = N_GAIN_TC - 1;
    // `i` is left at `imax` when no entry is reached, as in the reference
    let mut i = istart;
    while i < imax {
        if sub(gain_trans, TBL_GAIN_TRANS_TC_FX[i as usize]) <= 0 {
            *quant_index = i;
            break;
        }
        i += 1;
    }

    // Retrieve quantized gain with sign
    let gain_trans = i_mult2(TBL_GAIN_TRANS_TC_FX[i as usize], tmp16);
    let tmp16 = sub(q_new, add(gscale, 13 - 16 + 1)); // remove 16 from rounding
    for value in exc.iter_mut() {
        *value = round_word(l_shl(l_mult(*value, gain_trans), tmp16));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_small_transition_gain_is_quantised_on_the_fine_part_of_the_table() {
        let mut exc = [8192i16; 4];
        let (mut index, mut sign) = (0, 0);
        gain_trans_enc(4000, &mut exc, &mut index, &mut sign, 3);
        assert_eq!((index, sign), (0, 1));
    }

    #[test]
    fn a_negative_transition_gain_flips_the_sign_of_the_contribution() {
        let mut exc = [8192i16; 4];
        let (mut index, mut sign) = (0, 0);
        gain_trans_enc(-4000, &mut exc, &mut index, &mut sign, 3);
        assert_eq!(sign, 0);
        assert!(exc.iter().all(|&value| value < 0));
    }

    #[test]
    fn the_bwe_scaling_matches_the_reference_macro() {
        assert_eq!(hibnd(64), 160);
        assert_eq!(hibnd(231), 577);
    }
}
