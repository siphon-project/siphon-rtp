//! TS 26.442 `lib_enc/setmodeindex.c`: the between-frame (re)configuration of the core coder for a
//! new bit rate or bandwidth.

use crate::evs::cnst::MODE1;
use crate::evs::enc::core_enc_switch::core_coder_mode_switch;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{l_sub, sub};

/// The arguments `SetModeIndex` calls `core_coder_mode_switch` with (the state's own bandwidth, the
/// bit rate and the shift), or `None` when it does not reconfigure the core: it does when the bit
/// rate or the bandwidth differs from the last frame's, when the last frame was coded in MODE1, or
/// when the channel-aware mode changed.
#[must_use]
pub fn mode_switch_arguments(
    st: &EncoderState,
    total_brate: i32,
    bwidth: i16,
    shift: i16,
) -> Option<(i16, i32, i16)> {
    let needed = l_sub(st.last_total_brate, total_brate) != 0
        || sub(st.last_bwidth, bwidth) != 0
        || sub(st.last_codec_mode, MODE1) == 0
        || sub(st.rf_mode_last, st.rf_mode) != 0;
    needed.then_some((st.bwidth, total_brate, shift))
}

/// `SetModeIndex`: reconfigure the core coder between frames for `total_brate` (the bandwidth it
/// switches to is the state's own `bwidth`). Must not be called while a frame is encoded.
pub fn set_mode_index(st: &mut EncoderState, total_brate: i32, bwidth: i16, shift: i16) {
    // Reconfigure the core coder
    if let Some((bandwidth, bitrate, shift)) = mode_switch_arguments(st, total_brate, bwidth, shift)
    {
        core_coder_mode_switch(st, bandwidth, bitrate, shift);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.last_total_brate = 13200;
        st.last_bwidth = 2;
        st.last_codec_mode = 2; // MODE2
        st.rf_mode_last = 0;
        st.rf_mode = 0;
        st
    }

    #[test]
    fn an_unchanged_configuration_does_not_switch() {
        assert_eq!(mode_switch_arguments(&state(), 13200, 2, 7), None);
    }

    #[test]
    fn each_changed_input_switches_for_the_states_bandwidth() {
        let mut st = state();
        st.bwidth = 3;
        assert_eq!(mode_switch_arguments(&st, 16400, 2, 7), Some((3, 16400, 7)));
        assert_eq!(mode_switch_arguments(&st, 13200, 1, 7), Some((3, 13200, 7)));
        st.last_codec_mode = MODE1;
        assert_eq!(mode_switch_arguments(&st, 13200, 2, 7), Some((3, 13200, 7)));
        let mut st = state();
        st.rf_mode = 1;
        assert!(mode_switch_arguments(&st, 13200, 2, 7).is_some());
    }
}
