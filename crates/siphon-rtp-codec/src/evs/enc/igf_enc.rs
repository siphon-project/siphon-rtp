//! TS 26.442 `lib_enc/igf_enc.c`: the integral gap filling encoder (`IGFEncSetMode`).

use crate::evs::cnst::{BITBUFSIZE, IGF_MAX_SFB, IGF_MAX_TILES, IGF_START_MN, N_MAX_TCX};
use crate::evs::com::igf_base::igf_common_funcs_igf_configuration;
use crate::evs::enc::igf_scf_enc::igf_scf_encoder_open;
use crate::evs::enc::state::IgfEncInstance;
use crate::itu::basic_ops::sub;

/// Whether `IGFEncSetMode` found an IGF configuration for the bit rate and bandwidth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgfConfiguration {
    /// The IGF range is set.
    Configured,
    /// No configuration: the reference prints an error and leaves the range invalid.
    Failed,
}

/// `IGFEncSetMode`: configure the encoder for a bit rate, bandwidth mode and RF mode, and reset
/// its memories. A bit rate without an IGF configuration leaves the info fields at the reference's
/// error values; where the reference prints "IGFEncSetMode: initialization error!", this returns
/// [`IgfConfiguration::Failed`] for the caller to report.
#[must_use]
pub fn igf_enc_set_mode(
    h_instance: &mut IgfEncInstance,
    bit_rate: i32,
    mode: i16,
    rf_mode: i16,
) -> IgfConfiguration {
    let private_data = &mut h_instance.igf_data;
    private_data.igf_bitstream_bits = 0;
    private_data.igf_scf_quantized[..IGF_MAX_SFB as usize].fill(0);
    private_data.igf_curr_whitening_level[..IGF_MAX_TILES as usize].fill(0);
    private_data.igf_prev_whitening_level[..IGF_MAX_TILES as usize].fill(0);
    private_data.igf_bitstream[..(BITBUFSIZE / 8) as usize].fill(0);
    private_data.was_transient = 0;
    private_data.prev_sfm_fir[..IGF_MAX_TILES as usize].fill(0);
    private_data.prev_sfm_iir[..IGF_MAX_TILES as usize].fill(0);

    let configured =
        igf_common_funcs_igf_configuration(bit_rate, mode, &mut private_data.igf_info, rf_mode)
            != 0;
    if configured {
        igf_scf_encoder_open(
            &mut private_data.h_igfscf_arith_enc,
            sub(
                private_data.igf_info.grid[0].stop_sfb,
                private_data.igf_info.grid[0].start_sfb,
            ),
            bit_rate,
            mode,
            rf_mode,
        );
        h_instance.info_sampling_rate = private_data.igf_info.sample_rate;
        h_instance.info_start_frequency = private_data.igf_info.grid[0].start_frequency;
        h_instance.info_stop_frequency = private_data.igf_info.grid[0].stop_frequency;
        h_instance.info_start_line = private_data.igf_info.grid[0].start_line;
        h_instance.info_stop_line = private_data.igf_info.grid[0].stop_line;
    } else {
        // IGF configuration failed -> error!
        h_instance.info_sampling_rate = 0;
        h_instance.info_start_frequency = -1;
        h_instance.info_stop_frequency = -1;
        h_instance.info_start_line = -1;
        h_instance.info_stop_line = -1;
    }

    let outcome = if configured {
        IgfConfiguration::Configured
    } else {
        IgfConfiguration::Failed
    };

    // reset remaining variables
    h_instance.info_total_bits_written = 0;
    h_instance.info_total_bits_per_frame_written = 0;
    h_instance.flattening_trigger = 0;
    h_instance.spec_be_igf_e = 0;
    h_instance.tns_prediction_gain = 0;
    h_instance.spec_be_igf[..(N_MAX_TCX - IGF_START_MN) as usize].fill(0);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::IGF_MODE_SWB;

    #[test]
    fn a_configured_mode_publishes_the_igf_range() {
        let mut instance = Box::new(IgfEncInstance::zeroed());
        instance.spec_be_igf.fill(9);
        assert_eq!(
            igf_enc_set_mode(&mut instance, 24400, IGF_MODE_SWB, 0),
            IgfConfiguration::Configured
        );
        assert!(instance.info_stop_frequency > instance.info_start_frequency);
        assert!(instance.info_start_line > 0);
        assert!(instance.spec_be_igf[..836].iter().all(|&v| v == 0));
    }

    #[test]
    fn an_unconfigured_bit_rate_marks_the_range_invalid() {
        let mut instance = Box::new(IgfEncInstance::zeroed());
        assert_eq!(
            igf_enc_set_mode(&mut instance, 7200, IGF_MODE_SWB, 0),
            IgfConfiguration::Failed
        );
        assert_eq!(instance.info_sampling_rate, 0);
        assert_eq!(
            (
                instance.info_start_frequency,
                instance.info_stop_frequency,
                instance.info_start_line,
                instance.info_stop_line
            ),
            (-1, -1, -1, -1)
        );
    }
}
