//! TS 26.442 `lib_enc/FEC_enc_fx.c`: the side information for the frame erasure concealment
//! (TS 26.445 §5.2.2.1.5): the signal class, the frame energy and the position of the last
//! glottal pulse of a frame, as sent at the higher ACELP rates.

use crate::evs::cnst::{
    ACELP_11K60, ACELP_16K40, ACELP_24K40, ACELP_32K, AUDIO, FEC_BITS_CLS, FEC_BITS_ENR,
    FEC_BITS_POS, IND_FEC_CLAS, IND_FEC_ENR, IND_FEC_POS, LG10_S3_0, TRANSITION, UNVOICED,
    UNVOICED_CLAS, UNVOICED_TRANSITION, VOICED, VOICED_CLAS, VOICED_TRANSITION,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::findpulse::findpulse;
use crate::evs::com::frame_ener::frame_ener;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::shr_r;
use crate::itu::basic_ops::{add, extract_h, l_shl, negate, shr, sub};
use crate::itu::oper_32b::mpy_32_16;

/// `FEC_encode_fx`: write the FEC side information of the frame (GENERIC, VOICED, TRANSITION and
/// INACTIVE-as-generic coder types at core rates of 11.6 kbit/s and above): the class of the
/// signal (2 bits, not for VOICED), the energy of the synthesis (5 bits, from 16.4 kbit/s), the
/// position of the last glottal pulse of the previous frame (8 bits, from 32 kbit/s) and
/// `last_pulse_pos`, the position of the last glottal pulse of this frame for the next one (from
/// 24.4 kbit/s, else 0). `fpit` is the closed-loop fractional pitch per subframe, `res` the LP
/// residual, `synth` the synthesis.
#[allow(clippy::too_many_arguments)]
pub fn fec_encode(
    st: &mut EncoderState,
    synth: &[i16],
    coder_type: i16,
    clas: i16,
    fpit: &[i16],
    res: &[i16],
    last_pulse_pos: &mut i16,
    l_frame: i16,
    total_brate: i32,
    core_brate: i32,
    q_new: i16,
    shift: i16,
) {
    let mut sign: i16 = 0;
    let mut enr_q: i32 = 1;

    if sub(coder_type, UNVOICED) > 0
        && sub(coder_type, AUDIO) < 0
        && core_brate >= i32::from(ACELP_11K60)
    {
        // encode signal class (not needed for VC mode since it is clearly voiced) (2 bits)
        if sub(coder_type, VOICED) != 0 {
            let index = if sub(clas, UNVOICED_CLAS) == 0 {
                0
            } else if sub(clas, VOICED_TRANSITION) == 0 || sub(clas, UNVOICED_TRANSITION) == 0 {
                1
            } else if sub(clas, VOICED_CLAS) == 0 {
                2
            } else {
                3
            };
            push_indice(st, IND_FEC_CLAS, index, FEC_BITS_CLS);
        }

        // encode frame energy (5 bits)
        if total_brate >= i32::from(ACELP_16K40) && sub(coder_type, TRANSITION) != 0 {
            // GENERIC and VOICED frames
            let exp_enrq = frame_ener(
                l_frame,
                clas,
                synth,
                shr_r(fpit[sub(shr(l_frame, 6), 1) as usize], 6),
                &mut enr_q,
                l_frame,
                q_new,
                shift,
                1,
            );
            let enr_lg_frac = log2_norm_lc(enr_q);
            let enr_lg_ent = sub(30, exp_enrq);
            let l_tmp = mpy_32_16(enr_lg_ent, enr_lg_frac, LG10_S3_0);
            let mut tmp_s = extract_h(l_shl(l_tmp, 1));
            tmp_s = tmp_s.min(31);
            tmp_s = tmp_s.max(0);
            push_indice(st, IND_FEC_ENR, tmp_s as u16, FEC_BITS_ENR);
        }

        // encode last glottal pulse position (8 bits)
        if total_brate >= i32::from(ACELP_32K) && sub(coder_type, TRANSITION) != 0 {
            // GENERIC frames
            // take the 1st subframe pit, since it is easier to get on decoder side
            let tmp_fer_pitch = shr(fpit[0], 6);
            sign = 0;
            let mut maxi = *last_pulse_pos;
            if maxi < 0 {
                sign = 1;
                maxi = negate(maxi);
            }
            if sub(tmp_fer_pitch, 128) >= 0 {
                maxi = shr(maxi, 1);
            }
            if sub(maxi, 127) > 0 {
                maxi = 0;
            }
            if sign == 1 {
                maxi = add(maxi, 128); // use 8 bits (MSB represent the sign of the pulse)
            }
            push_indice(st, IND_FEC_POS, maxi as u16, FEC_BITS_POS);
        }

        let mut maxi: i16 = 0;
        // If bitrate < 24k4, then the pitch is not represented in the same domain (12.8k instead
        // of 16k)
        if sub(clas, VOICED_CLAS) >= 0 && total_brate >= i32::from(ACELP_24K40) {
            maxi = findpulse(
                l_frame,
                res,
                shr_r(fpit[sub(shr(l_frame, 6), 1) as usize], 6),
                0,
                &mut sign,
            );
            if sign == 1 {
                maxi = negate(maxi);
            }
        }
        *last_pulse_pos = maxi;
    } else {
        *last_pulse_pos = 0;
    }
}
