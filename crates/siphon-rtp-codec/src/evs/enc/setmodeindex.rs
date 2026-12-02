//! TS 26.442 `lib_enc/setmodeindex.c`: the between-frame (re)configuration of the core coder for a
//! new bit rate or bandwidth.

use crate::evs::cnst::MODE1;
use crate::evs::enc::core_enc_switch::core_coder_mode_switch;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{l_sub, sub};

/// Whether `SetModeIndex` reconfigures the core for `total_brate` and `bwidth`: the bit rate or the
/// bandwidth differs from the last frame's, the last frame was coded in MODE1, or the channel-aware
/// mode changed.
#[must_use]
pub fn mode_switch_needed(st: &EncoderState, total_brate: i32, bwidth: i16) -> bool {
    l_sub(st.last_total_brate, total_brate) != 0
        || sub(st.last_bwidth, bwidth) != 0
        || sub(st.last_codec_mode, MODE1) == 0
        || sub(st.rf_mode_last, st.rf_mode) != 0
}

/// `SetModeIndex`: reconfigure the core coder between frames for `total_brate` (the bandwidth it
/// switches to is the state's own `bwidth`). Must not be called while a frame is encoded.
pub fn set_mode_index(st: &mut EncoderState, total_brate: i32, bwidth: i16, shift: i16) {
    // Reconfigure the core coder
    if mode_switch_needed(st, total_brate, bwidth) {
        let bandwidth = st.bwidth;
        core_coder_mode_switch(st, bandwidth, total_brate, shift);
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
        assert!(!mode_switch_needed(&state(), 13200, 2));
    }

    #[test]
    fn each_changed_input_switches() {
        assert!(mode_switch_needed(&state(), 16400, 2));
        assert!(mode_switch_needed(&state(), 13200, 1));
        let mut st = state();
        st.last_codec_mode = MODE1;
        assert!(mode_switch_needed(&st, 13200, 2));
        let mut st = state();
        st.rf_mode = 1;
        assert!(mode_switch_needed(&st, 13200, 2));
    }
}
