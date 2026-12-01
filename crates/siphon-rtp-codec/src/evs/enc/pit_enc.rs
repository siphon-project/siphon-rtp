//! TS 26.442 `lib_enc/pit_enc_fx.c`: closed-loop pitch search and pitch lag quantisation
//! (TS 26.445 §5.2.3.1.4).

use crate::evs::cnst::{
    ACELP_13K20, ACELP_6K60, ACELP_7K20, ACELP_8K85, AUDIO, GENERIC, L_FRAME, L_FRAME16K,
    L_INTERPOL1, L_SUBFR, PIT16K_FR1_EXTEND_9B, PIT16K_FR2_EXTEND_10B, PIT16K_FR2_EXTEND_9B,
    PIT16K_MAX, PIT16K_MIN, PIT16K_MIN_EXTEND, PIT_FR1_8B, PIT_FR1_9B, PIT_FR1_DOUBLEEXTEND_8B,
    PIT_FR1_DOUBLEEXTEND_9B, PIT_FR1_EXTEND_8B, PIT_FR1_EXTEND_9B, PIT_FR2_9B,
    PIT_FR2_DOUBLEEXTEND_9B, PIT_FR2_EXTEND_9B, PIT_MAX, PIT_MIN, PIT_MIN_DOUBLEEXTEND,
    PIT_MIN_EXTEND, VOICED,
};
use crate::evs::com::bitstream::{bit_alloc_idx, bit_alloc_idx_16khz, push_indice};
use crate::evs::com::interpol::interpol_4;
use crate::evs::com::limit_t0::limit_t0;
use crate::evs::com::math_op::{i_mult2, isqrt_lc};
use crate::evs::com::tools::conv;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{ACB_BITS_16KHZ_TBL, ACB_BITS_TBL};
use crate::itu::basic_ops::{
    add, extract_h, l_mac, l_mult, l_shl, mult_r, negate, norm_l, round_word, shl, shr, sub,
};

/// `IND_PITCH`: the first index of the ACELP subframe loop in the list of indices (`cnst_fx.h`'s
/// `enum`, which `gen_cnst.py` does not export; pinned to the reference by the oracle test).
pub const IND_PITCH: i16 = 95;

/// The read-only inputs of one subframe's pitch search (`pit_encode_fx`'s parameters that it
/// does not change): the excitation with its history before `subframe` (the index of the C
/// pointer `&exc[i_subfr]`), the target, the weighted filter's impulse response and the
/// open-loop pitch estimates of the frame.
struct SubframeInput<'a> {
    exc: &'a [i16],
    subframe: usize,
    xn: &'a [i16],
    h1: &'a [i16],
    t_op: &'a [i16],
    i_subfr: i16,
    l_subfr: i16,
    l_frame: i16,
}

/// The closed-loop pitch of the previous subframe and the search limits `pit_encode_fx` keeps
/// between subframes.
struct SearchState<'a> {
    limit_flag: &'a mut i16,
    t0_min: &'a mut i16,
    t0_max: &'a mut i16,
    t0: &'a mut i16,
    t0_frac: &'a mut i16,
}

impl SearchState<'_> {
    /// `limit_T0_fx` into `T0_min` / `T0_max`, centred on `pitch` (no fraction), with the current
    /// `limit_flag`.
    fn limit(&mut self, l_frame: i16, delta: i16, pit_flag: i16, pitch: i16) {
        (*self.t0_min, *self.t0_max) =
            limit_t0(l_frame, delta, pit_flag, *self.limit_flag, pitch, 0);
    }

    /// `pitch_fr4_fx` over the current limits into `T0` / `T0_frac`.
    fn search(
        &mut self,
        input: &SubframeInput,
        pit_flag: i16,
        t0_fr2: i16,
        t0_fr1: i16,
        l_frame: i16,
        l_subfr: i16,
    ) {
        *self.t0 = pitch_fr4(
            input.exc,
            input.subframe,
            input.xn,
            input.h1,
            *self.t0_min,
            *self.t0_max,
            self.t0_frac,
            pit_flag,
            *self.limit_flag,
            t0_fr2,
            t0_fr1,
            l_frame,
            l_subfr,
        );
    }
}

/// `pit_encode_fx`: close-loop pitch lag search and pitch lag quantisation of one subframe;
/// the adaptive excitation `exc` (with its history before `exc_at`, the index of the C pointer
/// `exc`; the search reads `exc[exc_at + i_subfr - t..]`) is read, not changed. `t_op` holds the
/// open-loop pitch estimates of the frame, `t0_min` / `t0_max` the search limits and `t0` /
/// `t0_frac` the closed-loop pitch of the previous subframe on entry and of this one on exit.
/// Returns the fractional pitch in Q6.
pub fn pit_encode(
    st: &mut EncoderState,
    core_brate: i32,
    opt_amr_wb: i16,
    l_frame: i16,
    coder_type: i16,
    limit_flag: &mut i16,
    i_subfr: i16,
    exc: &[i16],
    exc_at: usize,
    l_subfr: i16,
    t_op: &[i16],
    t0_min: &mut i16,
    t0_max: &mut i16,
    t0: &mut i16,
    t0_frac: &mut i16,
    h1: &[i16],
    xn: &[i16],
) -> i16 {
    let input = SubframeInput {
        exc,
        subframe: exc_at + i_subfr as usize,
        xn,
        h1,
        t_op,
        i_subfr,
        l_subfr,
        l_frame,
    };
    let mut search = SearchState {
        limit_flag,
        t0_min,
        t0_max,
        t0,
        t0_frac,
    };

    // Set pit_flag to 0 for every subframe with absolute pitch search
    let mut pit_flag = i_subfr;
    if sub(i_subfr, 2 * L_SUBFR) == 0 {
        pit_flag = 0;
    }

    // Limit range of pitch search
    // Fractional pitch search
    // Pitch quantization
    if opt_amr_wb == 0 {
        pit_encode_evs(
            st,
            core_brate,
            coder_type,
            &input,
            &mut search,
            &mut pit_flag,
        );
    } else {
        pit_encode_amr_wb_io(st, core_brate, &input, &mut search, &mut pit_flag);
    }

    // Compute floating pitch output
    // pitch = (float)(*T0) + (float)(*T0_frac)/4.0f;  save subframe pitch values Q6
    shl(add(shl(*search.t0, 2), *search.t0_frac), 4)
}

/// `pit_encode_fx` outside the AMR-WB IO mode: the limits of the quantisation, the number of
/// bits, and the pitch search and quantisation of the AUDIO, VOICED and GENERIC coder types.
fn pit_encode_evs(
    st: &mut EncoderState,
    core_brate: i32,
    coder_type: i16,
    input: &SubframeInput,
    search: &mut SearchState,
    pit_flag: &mut i16,
) {
    let (i_subfr, l_frame) = (input.i_subfr, input.l_frame);
    let mut mult_top: i16 = 1;

    // pitch Q: Set limit_flag to 0 for restrained limits, and 1 for extended limits
    if i_subfr == 0 {
        *search.limit_flag = 1;
        if sub(coder_type, VOICED) == 0 {
            *search.limit_flag = 2; // double-extended limits
        }
        if sub(coder_type, GENERIC) == 0 && core_brate == i32::from(ACELP_7K20) {
            *search.limit_flag = 0;
        }
    } else if sub(i_subfr, 2 * L_SUBFR) == 0
        && sub(coder_type, GENERIC) == 0
        && core_brate <= i32::from(ACELP_13K20)
    {
        // if( *T0 > (PIT_FR1_EXTEND_8b + PIT_MIN)>>1 )
        if sub(*search.t0, shr(add(PIT_FR1_EXTEND_8B, PIT_MIN), 1)) > 0 {
            *search.limit_flag = 0;
        }
    }

    if *search.limit_flag == 0
        && ((i_subfr == 0 && sub(input.t_op[0], PIT_MIN) < 0)
            || (sub(i_subfr, 2 * L_SUBFR) == 0 && sub(input.t_op[1], PIT_MIN) < 0))
    {
        mult_top = 2;
    }

    // Retrieve the number of Q bits
    let mut n_bits: i16 = 0;
    if sub(coder_type, AUDIO) != 0 {
        // find the number of bits
        if sub(l_frame, L_FRAME) == 0 {
            n_bits = ACB_BITS_TBL[bit_alloc_idx(core_brate, coder_type, i_subfr, 0) as usize];
        } else {
            // L_frame == L_FRAME16k
            n_bits = ACB_BITS_16KHZ_TBL
                [bit_alloc_idx_16khz(core_brate, coder_type, i_subfr, 0) as usize];
        }
    }
    if sub(coder_type, AUDIO) == 0 {
        pit_encode_audio(st, input, search, pit_flag, mult_top);
    } else if sub(coder_type, VOICED) == 0 {
        pit_encode_voiced(st, input, search, pit_flag, mult_top, n_bits);
    } else {
        pit_encode_generic(st, input, search, *pit_flag, mult_top, n_bits);
    }
}

/// `pit_encode_fx`, AUDIO mode (both the ACELP@12k8 and the ACELP@16k core).
fn pit_encode_audio(
    st: &mut EncoderState,
    input: &SubframeInput,
    search: &mut SearchState,
    pit_flag: &mut i16,
    mult_top: i16,
) {
    let (i_subfr, l_frame, l_subfr) = (input.i_subfr, input.l_frame, input.l_subfr);
    let delta = 4;
    if sub(l_subfr, l_frame / 2) == 0 && i_subfr != 0 && sub(l_frame, L_FRAME) == 0 {
        *pit_flag = L_SUBFR;
    }
    let n_bits = if *pit_flag == 0 { 10 } else { 6 };

    // pitch lag search limitation
    if i_subfr == 0 {
        search.limit(l_frame, delta, *pit_flag, product(mult_top, input.t_op[0]));
    } else if sub(i_subfr, 2 * L_SUBFR) == 0 && *pit_flag == 0 {
        search.limit(l_frame, delta, *pit_flag, product(mult_top, input.t_op[1]));
    }

    // search and encode the closed loop pitch period
    search.search(input, *pit_flag, PIT_MAX, PIT_MAX, L_FRAME, l_subfr);

    pit_q_enc(
        st,
        0,
        n_bits,
        delta,
        *pit_flag,
        *search.limit_flag,
        *search.t0,
        *search.t0_frac,
        search.t0_min,
        search.t0_max,
    );
}

/// `pit_encode_fx`, VOICED mode (ACELP@12k8 core only).
fn pit_encode_voiced(
    st: &mut EncoderState,
    input: &SubframeInput,
    search: &mut SearchState,
    pit_flag: &mut i16,
    mult_top: i16,
    n_bits: i16,
) {
    let i_subfr = input.i_subfr;
    let delta = 4;
    if sub(i_subfr, 2 * L_SUBFR) == 0 {
        *pit_flag = i_subfr;
    }

    // pitch lag search limitation
    if i_subfr == 0 {
        search.limit(L_FRAME, delta, *pit_flag, product(mult_top, input.t_op[0]));
    }

    // search and encode the closed loop pitch period
    if sub(n_bits, 9) == 0 || sub(n_bits, 5) == 0 {
        search.search(
            input,
            *pit_flag,
            PIT_FR2_DOUBLEEXTEND_9B,
            PIT_FR1_DOUBLEEXTEND_9B,
            L_FRAME,
            L_SUBFR,
        );
    } else if sub(n_bits, 10) == 0 {
        search.search(input, *pit_flag, PIT_MAX, PIT_MAX, L_FRAME, L_SUBFR);
    }

    pit_q_enc(
        st,
        0,
        n_bits,
        delta,
        *pit_flag,
        *search.limit_flag,
        *search.t0,
        *search.t0_frac,
        search.t0_min,
        search.t0_max,
    );
}

/// `pit_encode_fx`, GENERIC mode (both the ACELP@12k8 and the ACELP@16k core).
fn pit_encode_generic(
    st: &mut EncoderState,
    input: &SubframeInput,
    search: &mut SearchState,
    pit_flag: i16,
    mult_top: i16,
    n_bits: i16,
) {
    let (i_subfr, l_frame) = (input.i_subfr, input.l_frame);
    let delta = 8;

    // pitch lag search limitation
    if i_subfr == 0 {
        search.limit(l_frame, delta, pit_flag, product(mult_top, input.t_op[0]));
    } else if sub(i_subfr, 2 * L_SUBFR) == 0 {
        search.limit(l_frame, delta, pit_flag, product(mult_top, input.t_op[1]));
    }

    // search and encode the closed loop pitch period
    if sub(l_frame, L_FRAME) == 0 {
        if sub(n_bits, 8) == 0 || sub(n_bits, 5) == 0 {
            let (t0_fr2, t0_fr1) = if *search.limit_flag == 0 {
                (PIT_MIN, PIT_FR1_8B)
            } else {
                (PIT_MIN_EXTEND, PIT_FR1_EXTEND_8B)
            };
            search.search(input, pit_flag, t0_fr2, t0_fr1, L_FRAME, L_SUBFR);
        } else if sub(n_bits, 9) == 0 || sub(n_bits, 6) == 0 {
            let (t0_fr2, t0_fr1) = if *search.limit_flag == 0 {
                (PIT_FR2_9B, PIT_FR1_9B)
            } else {
                (PIT_FR2_EXTEND_9B, PIT_FR1_EXTEND_9B)
            };
            search.search(input, pit_flag, t0_fr2, t0_fr1, L_FRAME, L_SUBFR);
        } else if sub(n_bits, 10) == 0 {
            search.search(input, pit_flag, PIT_MAX, PIT_MAX, L_FRAME, L_SUBFR);
        }

        pit_q_enc(
            st,
            0,
            n_bits,
            delta,
            pit_flag,
            *search.limit_flag,
            *search.t0,
            *search.t0_frac,
            search.t0_min,
            search.t0_max,
        );
    } else {
        // L_frame == L_FRAME16k
        if sub(n_bits, 9) == 0 || sub(n_bits, 6) == 0 {
            search.search(
                input,
                pit_flag,
                PIT16K_FR2_EXTEND_9B,
                PIT16K_FR1_EXTEND_9B,
                L_FRAME16K,
                L_SUBFR,
            );
        } else if n_bits == 10 {
            search.search(
                input,
                pit_flag,
                PIT16K_FR2_EXTEND_10B,
                PIT16K_MAX,
                L_FRAME16K,
                L_SUBFR,
            );
        }

        pit16k_q_enc(
            st,
            n_bits,
            *search.limit_flag,
            *search.t0,
            *search.t0_frac,
            search.t0_min,
            search.t0_max,
        );
    }
}

/// `pit_encode_fx` in the AMR-WB IO mode: 8 or 9 bits at the first subframe (and at the third at
/// 8.85 kbit/s and above), 5 or 6 relative to it otherwise.
fn pit_encode_amr_wb_io(
    st: &mut EncoderState,
    core_brate: i32,
    input: &SubframeInput,
    search: &mut SearchState,
    pit_flag: &mut i16,
) {
    let i_subfr = input.i_subfr;
    let delta = 8;
    *search.limit_flag = 0;
    let mult_top: i16 = 1;
    let n_bits = if core_brate == i32::from(ACELP_6K60) {
        let mut bits = 5;

        // pitch lag search limitation
        if i_subfr == 0 {
            search.limit(L_FRAME, delta, *pit_flag, i_mult2(mult_top, input.t_op[0]));
            bits = 8;
        }

        if sub(i_subfr, 2 * L_SUBFR) == 0 {
            // rewrite pit_flag - it must not be zero
            *pit_flag = i_subfr;
        }

        // search and encode the closed loop pitch period
        search.search(input, *pit_flag, PIT_MIN, PIT_FR1_8B, L_FRAME, L_SUBFR);
        bits
    } else if core_brate == i32::from(ACELP_8K85) {
        let mut bits = 5;

        // pitch lag search limitation
        if i_subfr == 0 {
            search.limit(L_FRAME, delta, *pit_flag, i_mult2(mult_top, input.t_op[0]));
            bits = 8;
        } else if sub(i_subfr, 2 * L_SUBFR) == 0 {
            search.limit(L_FRAME, delta, *pit_flag, i_mult2(mult_top, input.t_op[1]));
            bits = 8;
        }

        // search and encode the closed loop pitch period
        search.search(input, *pit_flag, PIT_MIN, PIT_FR1_8B, L_FRAME, L_SUBFR);
        bits
    } else {
        let mut bits = 6;

        // pitch lag search limitation
        if i_subfr == 0 {
            search.limit(L_FRAME, delta, *pit_flag, i_mult2(mult_top, input.t_op[0]));
            bits = 9;
        } else if sub(i_subfr, 2 * L_SUBFR) == 0 {
            search.limit(L_FRAME, delta, *pit_flag, i_mult2(mult_top, input.t_op[1]));
            bits = 9;
        } else {
            // T0_frac==0 to keep IO with AMR-WB
            (*search.t0_min, *search.t0_max) =
                limit_t0(L_FRAME, delta, *pit_flag, 0, *search.t0, 0);
        }

        // search and encode the closed loop pitch period
        search.search(input, *pit_flag, PIT_FR2_9B, PIT_FR1_9B, L_FRAME, L_SUBFR);
        bits
    };

    pit_q_enc(
        st,
        1,
        n_bits,
        delta,
        *pit_flag,
        *search.limit_flag,
        *search.t0,
        *search.t0_frac,
        search.t0_min,
        search.t0_max,
    );
}

/// The C `int` product of a small multiplier and a pitch, passed on as a `Word16` parameter
/// (the conversion keeps the low 16 bits).
fn product(multiplier: i16, pitch: i16) -> i16 {
    (i32::from(multiplier) * i32::from(pitch)) as i16
}

/// `abs_pit_enc_fx`: encode the pitch lag absolutely, with the resolution for the shortest
/// pitches given by `fr_steps` (2: the range in 8 bits, 4: in 9 bits). Returns the pitch index.
#[must_use]
pub fn abs_pit_enc(fr_steps: i16, limit_flag: i16, t0: i16, t0_frac: i16) -> i16 {
    let pitch_index;

    if limit_flag == 0 {
        if sub(fr_steps, 2) == 0 {
            // The pitch range is encoded absolutely with 8 bits and is divided as follows:
            //   PIT_MIN to PIT_FR1_8b-1  resolution 1/2 (frac = 0 or 2)
            //   PIT_FR1_8b to PIT_MAX    resolution 1   (frac = 0)
            if sub(t0, PIT_FR1_8B) < 0 {
                pitch_index = sub(add(shl(t0, 1), shr(t0_frac, 1)), PIT_MIN * 2);
            } else {
                pitch_index = add(sub(t0, PIT_FR1_8B), (PIT_FR1_8B - PIT_MIN) * 2);
            }
        } else if sub(fr_steps, 4) == 0 {
            // The pitch range is encoded absolutely with 9 bits and is divided as follows:
            //   PIT_MIN    to PIT_FR2_9b-1  resolution 1/4 (frac = 0,1,2 or 3)
            //   PIT_FR2_9b to PIT_FR1_9b-1  resolution 1/2 (frac = 0 or 2)
            //   PIT_FR1_9b to PIT_MAX       resolution 1   (frac = 0)
            if sub(t0, PIT_FR2_9B) < 0 {
                pitch_index = add(shl(t0, 2), sub(t0_frac, PIT_MIN * 4));
            } else if sub(t0, PIT_FR1_9B) < 0 {
                pitch_index = add(
                    sub(add(shl(t0, 1), shr(t0_frac, 1)), PIT_FR2_9B * 2),
                    (PIT_FR2_9B - PIT_MIN) * 4,
                );
            } else {
                pitch_index = add(
                    add(sub(t0, PIT_FR1_9B), (PIT_FR2_9B - PIT_MIN) * 4),
                    (PIT_FR1_9B - PIT_FR2_9B) * 2,
                );
            }
        } else {
            // fr_step == 0: not used in the codec
            pitch_index = 0;
        }
    } else if sub(limit_flag, 1) == 0 {
        // extended Q range
        if sub(fr_steps, 2) == 0 {
            // The pitch range is encoded absolutely with 8 bits and is divided as follows:
            //   PIT_MIN_EXTEND to PIT_FR1_EXTEND_8b-1  resolution 1/2 (frac = 0 or 2)
            //   PIT_FR1_EXTEND_8b to PIT_MAX_EXTEND    resolution 1   (frac = 0)
            if sub(t0, PIT_FR1_EXTEND_8B) < 0 {
                pitch_index = sub(add(shl(t0, 1), shr(t0_frac, 1)), PIT_MIN_EXTEND * 2);
            } else {
                pitch_index = add(
                    sub(t0, PIT_FR1_EXTEND_8B),
                    (PIT_FR1_EXTEND_8B - PIT_MIN_EXTEND) * 2,
                );
            }
        } else if sub(fr_steps, 4) == 0 {
            // The pitch range is encoded absolutely with 9 bits and is divided as follows:
            //   PIT_MIN_EXTEND    to PIT_FR2__EXTEND9b-1  resolution 1/4 (frac = 0,1,2 or 3)
            //   PIT_FR2_EXTEND_9b to PIT_FR1__EXTEND9b-1  resolution 1/2 (frac = 0 or 2)
            //   PIT_FR1_EXTEND_9b to PIT_MAX_EXTEND       resolution 1   (frac = 0)
            if sub(t0, PIT_FR2_EXTEND_9B) < 0 {
                pitch_index = add(shl(t0, 2), sub(t0_frac, PIT_MIN_EXTEND * 4));
            } else if t0 < PIT_FR1_EXTEND_9B {
                pitch_index = add(
                    sub(add(shl(t0, 1), shr(t0_frac, 1)), PIT_FR2_EXTEND_9B * 2),
                    (PIT_FR2_EXTEND_9B - PIT_MIN_EXTEND) * 4,
                );
            } else {
                pitch_index = add(
                    add(
                        sub(t0, PIT_FR1_EXTEND_9B),
                        (PIT_FR2_EXTEND_9B - PIT_MIN_EXTEND) * 4,
                    ),
                    (PIT_FR1_EXTEND_9B - PIT_FR2_EXTEND_9B) * 2,
                );
            }
        } else {
            // fr_step == 0: not used in the codec
            pitch_index = 0;
        }
    } else {
        // double-extended Q range
        if sub(fr_steps, 2) == 0 {
            // The pitch range is encoded absolutely with 8 bits and is divided as follows:
            //   PIT_MIN_DOUBLEEXTEND    to PIT_FR1_DOUBLEEXTEND_8b-1  resolution 1/2 (frac = 0 or 2)
            //   PIT_FR1_DOUBLEEXTEND_8b to PIT_MAX_EXTEND             resolution 1   (frac = 0)
            if sub(t0, PIT_FR1_DOUBLEEXTEND_8B) < 0 {
                pitch_index = sub(add(shl(t0, 1), shr(t0_frac, 1)), PIT_MIN_DOUBLEEXTEND * 2);
            } else {
                pitch_index = add(
                    sub(t0, PIT_FR1_DOUBLEEXTEND_8B),
                    (PIT_FR1_DOUBLEEXTEND_8B - PIT_MIN_DOUBLEEXTEND) * 2,
                );
            }
        } else if sub(fr_steps, 4) == 0 {
            // The pitch range is encoded absolutely with 9 bits and is divided as follows:
            //   PIT_MIN_DOUBLEEXTEND    to PIT_FR2_DOUBLEEXTEND9b-1  resolution 1/4 (frac = 0,1,2 or 3)
            //   PIT_FR2_DOUBLEEXTEND_9b to PIT_FR1_DOOBLEEXTEND9b-1  resolution 1/2 (frac = 0 or 2)
            //   PIT_FR1_DOUBLEEXTEND_9b to PIT_MAX_EXTEND           resolution 1   (frac = 0)
            if sub(t0, PIT_FR2_DOUBLEEXTEND_9B) < 0 {
                pitch_index = add(shl(t0, 2), sub(t0_frac, PIT_MIN_DOUBLEEXTEND * 4));
            } else if sub(t0, PIT_FR1_DOUBLEEXTEND_9B) < 0 {
                pitch_index = add(
                    sub(
                        add(shl(t0, 1), shr(t0_frac, 1)),
                        PIT_FR2_DOUBLEEXTEND_9B * 2,
                    ),
                    (PIT_FR2_DOUBLEEXTEND_9B - PIT_MIN_DOUBLEEXTEND) * 4,
                );
            } else {
                pitch_index = add(
                    add(
                        sub(t0, PIT_FR1_DOUBLEEXTEND_9B),
                        (PIT_FR2_DOUBLEEXTEND_9B - PIT_MIN_DOUBLEEXTEND) * 4,
                    ),
                    (PIT_FR1_DOUBLEEXTEND_9B - PIT_FR2_DOUBLEEXTEND_9B) * 2,
                );
            }
        } else {
            // fr_step == 0: not used in the codec
            pitch_index = 0;
        }
    }

    pitch_index
}

/// `delta_pit_enc_fx`: encode the pitch lag differentially from `t0_min` with the resolution given
/// by `fr_steps` (0: 1, 2: 1/2, 4: 1/4). Returns the pitch index.
#[must_use]
pub fn delta_pit_enc(fr_steps: i16, t0: i16, t0_frac: i16, t0_min: i16) -> i16 {
    let mut pitch_index = 0;

    if fr_steps == 0 {
        pitch_index = sub(t0, t0_min);
    } else if sub(fr_steps, 2) == 0 {
        // pitch_index = (T0 - T0_min) * 2 + (T0_frac>>1);
        pitch_index = add(shl(sub(t0, t0_min), 1), shr(t0_frac, 1));
    } else if sub(fr_steps, 4) == 0 {
        // pitch_index = (T0 - T0_min) * 4 + T0_frac;
        pitch_index = add(shl(sub(t0, t0_min), 2), t0_frac);
    }

    pitch_index
}

/// `pitch_fr4_fx`: find the closed loop pitch period with 1/4 subsample resolution in
/// `[t0_min, t0_max]` (at most 16 integer lags). `exc` is the excitation buffer and `exc_at` the
/// index of the C pointer (the search reads the history before it), `xn` the target signal, `h`
/// the impulse response of the weighted synthesis filter, `t0_fr2` / `t0_fr1` the minimum values
/// for resolution 1/2 and 1. Returns the chosen integer lag, its fraction (0, 1, 2 or 3) in
/// `pit_frac`.
pub fn pitch_fr4(
    exc: &[i16],
    exc_at: usize,
    xn: &[i16],
    h: &[i16],
    t0_min: i16,
    t0_max: i16,
    pit_frac: &mut i16,
    i_subfr: i16,
    limit_flag: i16,
    t0_fr2: i16,
    t0_fr1: i16,
    l_frame: i16,
    l_subfr: i16,
) -> i16 {
    // Total length = t0_max-t0_min+1+2*L_inter
    let mut corr_v = [0i16; 15 + 2 * L_INTERPOL1 as usize + 1];

    // initialization
    let pit_min = if limit_flag == 0 {
        if sub(l_frame, L_FRAME) == 0 {
            PIT_MIN
        } else {
            // L_frame == L_FRAME16k
            PIT16K_MIN
        }
    } else if sub(l_frame, L_FRAME) == 0 {
        if sub(limit_flag, 2) == 0 {
            PIT_MIN_DOUBLEEXTEND
        } else {
            PIT_MIN_EXTEND
        }
    } else {
        // L_frame == L_FRAME16k
        PIT16K_MIN_EXTEND
    };

    // - Find interval to compute normalized correlation
    // - allocate memory to normalized correlation vector
    // - Compute normalized correlation between target and filtered excitation
    let t_min = sub(t0_min, L_INTERPOL1);
    let t_max = add(t0_max, L_INTERPOL1);
    // corr[t_min..t_max] is corr_v[0..]: the C pointer is `&corr_v[-t_min]`
    let at = |t: i16| (i32::from(t) - i32::from(t_min)) as usize;

    norm_corr(exc, exc_at, xn, h, t_min, t_max, &mut corr_v, l_subfr);

    // Find integer pitch
    let mut max = corr_v[at(t0_min)];
    let mut t0 = t0_min;

    let mut i = add(t0_min, 1);
    while i <= t0_max {
        if corr_v[at(i)] >= max {
            t0 = i;
        }
        max = max.max(corr_v[at(i)]);
        i = add(i, 1);
    }

    if sub(t0_fr1, pit_min) == 0 {
        // don't search fraction (for 7b/4b quant)
        if i_subfr == 0 && sub(t0, t0_fr2) >= 0 {
            let mut i = shl(shr(t0, 1), 1); // 2 samples resolution
            if sub(add(i, 2), PIT_MAX) > 0 {
                i = sub(i, 2);
            }
            if sub(corr_v[at(i)], corr_v[at(i + 2)]) > 0 {
                t0 = i;
            } else {
                t0 = add(i, 2);
            }
        }
        *pit_frac = 0;

        return t0;
    }

    if i_subfr == 0 && sub(t0, t0_fr1) >= 0 {
        *pit_frac = 0;

        return t0;
    }

    // Search fractionnal pitch with 1/4 subsample resolution.
    // search the fractions around t0 and choose the one which maximizes
    // the interpolated normalized correlation.
    let t1 = t0;
    let mut step: i16 = 1; // 1/4 subsample resolution
    let mut fraction: i16 = 1;
    if (i_subfr == 0 && sub(t0, t0_fr2) >= 0) || sub(t0_fr2, pit_min) == 0 {
        step = 2; // 1/2 subsample resolution
        fraction = 2;
    }

    let mut cor_max;
    if sub(t0, t0_min) == 0 {
        // Limit case
        fraction = 0;
        cor_max = interpol_4(&corr_v, at(t0), fraction);
    } else {
        t0 = sub(t0, 1);
        cor_max = interpol_4(&corr_v, at(t0), fraction);
        let mut i = add(fraction, step);
        while i <= 3 {
            let temp = interpol_4(&corr_v, at(t0), i);
            if sub(temp, cor_max) > 0 {
                cor_max = temp;
                fraction = i;
            }
            i += step;
        }
    }

    let mut i = 0;
    while i <= 3 {
        let temp = interpol_4(&corr_v, at(t1), i);
        if sub(temp, cor_max) > 0 {
            cor_max = temp;
            fraction = i;
            t0 = t1;
        }
        i += step;
    }

    *pit_frac = fraction;

    t0
}

/// `norm_corr_fx`: the normalised correlation between the target vector `xn` and the filtered past
/// excitation (the correlation divided by the square root of the energy of the filtered
/// excitation), for the lags `t_min..=t_max`. `ncorr[t - t_min]` receives the C's `ncorr[t]` (Q15);
/// `exc[exc_at - t_min..]` is the first excitation vector read, the history before the C pointer.
pub fn norm_corr(
    exc: &[i16],
    exc_at: usize,
    xn: &[i16],
    h: &[i16],
    t_min: i16,
    t_max: i16,
    ncorr: &mut [i16],
    l_subfr: i16,
) {
    let mut excf = [0i16; L_FRAME16K as usize];
    let length = l_subfr.max(0) as usize;

    let mut k = negate(t_min);
    let exc_index = |k: i16| (exc_at as isize + isize::from(k)) as usize;

    // compute the filtered excitation for the first delay t_min
    conv(&exc[exc_index(k)..], h, &mut excf, l_subfr);

    // Compute rounded down 1/sqrt(energy of xn[])
    let mut l_tmp = l_mac(1, xn[0], xn[0]);
    for &sample in &xn[1..length] {
        l_tmp = l_mac(l_tmp, sample, sample);
    }
    let mut exp = norm_l(l_tmp);
    exp = sub(30, exp);

    exp = add(exp, 2); // energy of xn[] x 2 + rounded up
    let scale = negate(shr(exp, 1)); // (1<<scale) < 1/sqrt(energy rounded)

    // loop for every possible period
    let mut t = t_min;
    while t <= t_max {
        // Compute correlation between xn[] and excf[]
        l_tmp = l_mac(1, xn[0], excf[0]);
        for i in 1..length {
            l_tmp = l_mac(l_tmp, xn[i], excf[i]);
        }
        exp = norm_l(l_tmp);
        l_tmp = l_shl(l_tmp, exp);
        let exp_corr = sub(30, exp);
        let corr = extract_h(l_tmp);

        // Compute 1/sqrt(energy of excf[])
        l_tmp = l_mac(1, excf[0], excf[0]);
        for &sample in &excf[1..length] {
            l_tmp = l_mac(l_tmp, sample, sample);
        }

        exp = norm_l(l_tmp);
        l_tmp = l_shl(l_tmp, exp);
        let mut exp_norm = sub(30, exp);

        l_tmp = isqrt_lc(l_tmp, &mut exp_norm);
        let norm = extract_h(l_tmp);

        // Normalize correlation = correlation * (1/sqrt(energy))
        l_tmp = l_mult(corr, norm);
        l_tmp = l_shl(l_tmp, add(add(exp_corr, exp_norm), scale));

        ncorr[(i32::from(t) - i32::from(t_min)) as usize] = round_word(l_tmp);

        // update the filtered excitation excf[] for the next iteration
        if sub(t, t_max) != 0 {
            k -= 1;
            let sample = exc[exc_index(k)];
            for i in (1..length).rev() {
                // saturation can occur in add()
                excf[i] = round_word(l_mac(l_mult(excf[i - 1], 32767), sample, h[i]));
            }
            excf[0] = mult_r(sample, h[0]);
        }
        t = add(t, 1);
    }
}

/// `pit_Q_enc_fx`: encode the subframe pitch lag into the list of indices (`nBits` bits: 10, 9, 8
/// absolute or 6, 5, 4 relative) and, as the mode requires, update the delta search limits
/// `t0_min` / `t0_max`.
pub fn pit_q_enc(
    st: &mut EncoderState,
    opt_amr_wb: i16,
    n_bits: i16,
    delta: i16,
    pit_flag: i16,
    limit_flag: i16,
    t0: i16,
    t0_frac: i16,
    t0_min: &mut i16,
    t0_max: &mut i16,
) {
    let pitch_index;

    if sub(n_bits, 10) == 0 {
        // absolute encoding with 10 bits
        if limit_flag == 0 {
            // pitch_index = T0*4 + T0_frac - (PIT_MIN*4);
            pitch_index = sub(add(shl(t0, 2), t0_frac), PIT_MIN * 4);
        } else if sub(limit_flag, 1) == 0 {
            // pitch_index = T0*4 + T0_frac - (PIT_MIN_EXTEND*4);
            pitch_index = sub(add(shl(t0, 2), t0_frac), PIT_MIN_EXTEND * 4);
        } else {
            // limit_flag == 2
            // pitch_index = T0*4 + T0_frac - (PIT_MIN_DOUBLEEXTEND*4);
            pitch_index = sub(add(shl(t0, 2), t0_frac), PIT_MIN_DOUBLEEXTEND * 4);
        }
    } else if sub(n_bits, 9) == 0 {
        // absolute encoding with 9 bits
        pitch_index = abs_pit_enc(4, limit_flag, t0, t0_frac);

        // find T0_min and T0_max for delta search
        if opt_amr_wb != 0 {
            // T0_frac==0 to keep IO with AMR-WB
            (*t0_min, *t0_max) = limit_t0(L_FRAME, delta, pit_flag, 0, t0, 0);
        }
    } else if sub(n_bits, 8) == 0 {
        // absolute encoding with 8 bits
        pitch_index = abs_pit_enc(2, limit_flag, t0, t0_frac);

        // find T0_min and T0_max for delta search
        if opt_amr_wb != 0 {
            // T0_frac==0 to keep IO with AMR-WB
            (*t0_min, *t0_max) = limit_t0(L_FRAME, delta, pit_flag, 0, t0, 0);
        }
    } else if sub(n_bits, 6) == 0 {
        // relative encoding with 6 bits
        pitch_index = delta_pit_enc(4, t0, t0_frac, *t0_min);
    } else if sub(n_bits, 5) == 0 {
        // relative encoding with 5 bits
        if sub(delta, 8) == 0 {
            pitch_index = delta_pit_enc(2, t0, t0_frac, *t0_min);
        } else {
            // delta == 4
            pitch_index = delta_pit_enc(4, t0, t0_frac, *t0_min);
        }
    } else {
        // nBits == 4: relative encoding with 4 bits
        if sub(delta, 8) == 0 {
            pitch_index = delta_pit_enc(0, t0, t0_frac, *t0_min);
        } else {
            // delta == 4
            pitch_index = delta_pit_enc(2, t0, t0_frac, *t0_min);
        }
    }

    if opt_amr_wb == 0 {
        // find T0_min and T0_max for delta search
        (*t0_min, *t0_max) = limit_t0(L_FRAME, delta, L_SUBFR, limit_flag, t0, t0_frac);
    }

    push_indice(st, IND_PITCH, pitch_index as u16, n_bits);
}

/// `pit16k_Q_enc_fx`: encode the subframe pitch lag of the 16 kHz core (`nBits` 10, 9 or 6) and
/// update the delta search limits `t0_min` / `t0_max`.
pub fn pit16k_q_enc(
    st: &mut EncoderState,
    n_bits: i16,
    limit_flag: i16,
    t0: i16,
    t0_frac: i16,
    t0_min: &mut i16,
    t0_max: &mut i16,
) {
    let pitch_index;

    if sub(n_bits, 10) == 0 {
        // absolute encoding with 10 bits
        if sub(t0, PIT16K_FR2_EXTEND_10B) < 0 {
            // pitch_index = T0*4 + T0_frac - (PIT16k_MIN_EXTEND*4);
            pitch_index = add(shl(t0, 2), sub(t0_frac, PIT16K_MIN_EXTEND * 4));
        } else {
            // pitch_index = T0*2 + (T0_frac>>1) - (PIT16k_FR2_EXTEND_10b*2) +
            //               ((PIT16k_FR2_EXTEND_10b-PIT16k_MIN_EXTEND)*4);
            pitch_index = add(
                sub(add(shl(t0, 1), shr(t0_frac, 1)), PIT16K_FR2_EXTEND_10B * 2),
                (PIT16K_FR2_EXTEND_10B - PIT16K_MIN_EXTEND) * 4,
            );
        }

        push_indice(st, IND_PITCH, pitch_index as u16, n_bits);
    } else if sub(n_bits, 9) == 0 {
        // absolute encoding with 9 bits: the pitch range is encoded absolutely with 9 bits and
        // is divided as follows:
        //   PIT16k_EXTEND_MIN    to PIT16k_FR2_EXTEND_9b-1  resolution 1/4 (frac = 0,1,2 or 3)
        //   PIT16k_FR2_EXTEND_9b to PIT16k_FR1_EXTEND_9b-1  resolution 1/2 (frac = 0 or 2)
        //   PIT16k_FR1_EXTEND_9b to PIT16k_MAX_EXTEND       resolution 1   (frac = 0)
        if sub(t0, PIT16K_FR2_EXTEND_9B) < 0 {
            pitch_index = add(shl(t0, 2), sub(t0_frac, PIT16K_MIN_EXTEND * 4));
        } else if sub(t0, PIT16K_FR1_EXTEND_9B) < 0 {
            pitch_index = add(
                sub(add(shl(t0, 1), shr(t0_frac, 1)), PIT16K_FR2_EXTEND_9B * 2),
                (PIT16K_FR2_EXTEND_9B - PIT16K_MIN_EXTEND) * 4,
            );
        } else {
            pitch_index = add(
                add(
                    sub(t0, PIT16K_FR1_EXTEND_9B),
                    (PIT16K_FR2_EXTEND_9B - PIT16K_MIN_EXTEND) * 4,
                ),
                (PIT16K_FR1_EXTEND_9B - PIT16K_FR2_EXTEND_9B) * 2,
            );
        }

        push_indice(st, IND_PITCH, pitch_index as u16, 9);
    } else {
        // nBits == 6: relative encoding with 6 bits
        // pitch_index = (T0 - *T0_min) * 4 + T0_frac;
        pitch_index = add(shl(sub(t0, *t0_min), 2), t0_frac);

        push_indice(st, IND_PITCH, pitch_index as u16, n_bits);
    }

    (*t0_min, *t0_max) = limit_t0(L_FRAME16K, 8, L_SUBFR, limit_flag, t0, t0_frac);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::bitstream::reset_indices_enc;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn ind_pitch_is_the_first_index_of_the_subframe_loop() {
        assert_eq!(IND_PITCH, 95);
    }

    #[test]
    fn restrained_absolute_index_has_three_resolutions() {
        // 1/4 resolution below PIT_FR2_9b
        assert_eq!(abs_pit_enc(4, 0, PIT_MIN, 0), 0);
        assert_eq!(abs_pit_enc(4, 0, PIT_MIN, 3), 3);
        assert_eq!(abs_pit_enc(4, 0, PIT_MIN + 1, 0), 4);
        // 1/2 resolution from PIT_FR2_9b, 1 from PIT_FR1_9b
        assert_eq!(
            abs_pit_enc(4, 0, PIT_FR2_9B, 2),
            (PIT_FR2_9B - PIT_MIN) * 4 + 1
        );
        assert_eq!(
            abs_pit_enc(4, 0, PIT_FR1_9B, 0),
            (PIT_FR2_9B - PIT_MIN) * 4 + (PIT_FR1_9B - PIT_FR2_9B) * 2
        );
        assert_eq!(abs_pit_enc(2, 0, PIT_MIN, 2), 1);
        assert_eq!(abs_pit_enc(2, 0, PIT_FR1_8B, 0), (PIT_FR1_8B - PIT_MIN) * 2);
        assert_eq!(abs_pit_enc(0, 0, 100, 0), 0);
    }

    #[test]
    fn extended_and_double_extended_indices_start_at_their_minimum() {
        assert_eq!(abs_pit_enc(4, 1, PIT_MIN_EXTEND, 0), 0);
        assert_eq!(abs_pit_enc(2, 1, PIT_MIN_EXTEND, 0), 0);
        assert_eq!(abs_pit_enc(4, 2, PIT_MIN_DOUBLEEXTEND, 0), 0);
        assert_eq!(abs_pit_enc(2, 2, PIT_MIN_DOUBLEEXTEND, 2), 1);
    }

    #[test]
    fn delta_index_counts_from_the_lower_limit() {
        assert_eq!(delta_pit_enc(0, 50, 0, 47), 3);
        assert_eq!(delta_pit_enc(2, 50, 2, 47), 7);
        assert_eq!(delta_pit_enc(4, 50, 3, 47), 15);
        assert_eq!(delta_pit_enc(1, 50, 3, 47), 0);
    }

    #[test]
    fn pit_q_enc_pushes_the_pitch_index_and_the_amr_wb_limits() {
        let mut st = fresh();
        let (mut t0_min, mut t0_max) = (0, 0);
        pit_q_enc(&mut st, 1, 9, 8, 0, 0, 100, 0, &mut t0_min, &mut t0_max);
        let slot = &st.ind_list[IND_PITCH as usize];
        assert_eq!(slot.nb_bits, 9);
        assert_eq!(slot.value, abs_pit_enc(4, 0, 100, 0) as u16);
        assert_eq!((t0_min, t0_max), limit_t0(L_FRAME, 8, 0, 0, 100, 0));
    }

    #[test]
    fn pit16k_q_enc_pushes_a_relative_index_and_updates_the_limits() {
        let mut st = fresh();
        let (mut t0_min, mut t0_max) = (95, 110);
        pit16k_q_enc(&mut st, 6, 0, 100, 1, &mut t0_min, &mut t0_max);
        let slot = &st.ind_list[IND_PITCH as usize];
        assert_eq!((slot.nb_bits, slot.value), (6, 21));
        assert_eq!(
            (t0_min, t0_max),
            limit_t0(L_FRAME16K, 8, L_SUBFR, 0, 100, 1)
        );
    }

    /// A periodic excitation with period 40 and a unit-impulse weighted filter: the integer lag
    /// the search picks is the period (or a multiple within the window).
    #[test]
    fn pitch_fr4_finds_the_period_of_a_periodic_excitation() {
        let history = 300;
        let mut exc = vec![0i16; history + 64];
        for (i, value) in exc.iter_mut().enumerate() {
            *value = match i % 40 {
                0 => 3000,
                1 => 1500,
                2 => -800,
                _ => 0,
            };
        }
        let mut h = [0i16; 64];
        h[0] = 8192;
        let xn: Vec<i16> = exc[history..history + 64].to_vec();
        let mut frac = 0;
        let lag = pitch_fr4(
            &exc, history, &xn, &h, 32, 47, &mut frac, 64, 0, PIT_MIN, PIT_FR1_8B, L_FRAME, 64,
        );
        assert_eq!((lag, frac), (40, 0));
    }

    #[test]
    fn norm_corr_peaks_at_the_true_lag() {
        let history = 300;
        let mut exc = vec![0i16; history + 64];
        for (i, value) in exc.iter_mut().enumerate() {
            *value = if i % 50 < 3 { 2000 } else { 0 };
        }
        let mut h = [0i16; 64];
        h[0] = 16384;
        let xn: Vec<i16> = exc[history..history + 64].to_vec();
        let mut ncorr = [0i16; 24];
        norm_corr(&exc, history, &xn, &h, 44, 55, &mut ncorr, 64);
        let best = (0..12).max_by_key(|&i| ncorr[i]).unwrap_or(0);
        assert_eq!(best as i16 + 44, 50);
    }
}
