//! TS 26.442 `lib_enc/plc_enc_ext.c`: the encoder side of the guided packet loss concealment
//! (initialisation).

use crate::evs::cnst::{FB, GENERIC, L_SUBFR, M, ONSET, SWB, VOICED, VOICED_CLAS, WB};
use crate::evs::enc::state::PlcEncEvs;
use crate::evs::rom::LSF_INIT;
use crate::itu::basic_ops::{add, shr};

/// `NBITS_GACELP`: bits of the guided PLC's ACELP gain information.
const NBITS_GACELP: i16 = 5;

/// `open_PLC_ENC_EVS`: reset the PLC extension for a core sampling rate of `sample_rate`.
pub fn open_plc_enc_evs(h_plc_ext: &mut PlcEncEvs, sample_rate: i32) {
    h_plc_ext.enable_gplc = 0;
    h_plc_ext.calc_onlylsf = 1;
    h_plc_ext.n_bits = NBITS_GACELP;
    h_plc_ext.q_exp = 0;
    h_plc_ext.q_new = 0;
    h_plc_ext.mem_ma_14_q1[..M as usize].fill(0);
    h_plc_ext.mem_ar[..M as usize].fill(0);
    h_plc_ext.lsfold_14_q1[..M as usize].fill(0);
    h_plc_ext.lspold_q15[..M as usize].fill(0);
    h_plc_ext.old_exc_qold[..8].fill(0);
    h_plc_ext.lsfoldbfi0_14_q1[..M as usize].fill(0);
    h_plc_ext.lsfoldbfi1_14_q1[..M as usize].fill(0);
    h_plc_ext.lsf_adaptive_mean_14_q1[..M as usize].fill(0);
    h_plc_ext.stab_fac_q15 = 0;
    h_plc_ext.t0_4th = L_SUBFR;
    h_plc_ext.t0 = L_SUBFR;
    for itr in 0..M as usize {
        let value = if sample_rate == 12800 {
            LSF_INIT[itr]
        } else {
            add(LSF_INIT[itr], shr(LSF_INIT[itr], 2))
        };
        h_plc_ext.lsf_con[itr] = value;
        h_plc_ext.last_lsf_ref[itr] = value;
        h_plc_ext.last_lsf_con[itr] = value;
    }
}

/// `gPLC_encInfo`: choose the guided PLC mode of the frame (`enable_gplc`, the side-information
/// bits `n_bits`, and whether the pitch is to be searched, `calc_onlylsf`) from the core bit
/// rate and bandwidth, the class of the last frame and the coder type.
pub fn g_plc_enc_info(
    this: &mut PlcEncEvs,
    mode_bitrate: i32,
    mode_bandwidth: i16,
    old_clas: i16,
    coder_type: i16,
) {
    this.calc_onlylsf = 1;
    if (mode_bandwidth == WB && mode_bitrate == 24400)
        || (mode_bandwidth == SWB && mode_bitrate == 24400)
        || (mode_bandwidth == FB && mode_bitrate == 24400)
    {
        this.enable_gplc = 1;
        this.n_bits = 1;
        if (old_clas == VOICED_CLAS || old_clas == ONSET)
            && (coder_type == VOICED || coder_type == GENERIC)
        {
            this.n_bits = NBITS_GACELP;
            this.calc_onlylsf = 0;
        }
    } else {
        this.enable_gplc = 0;
        this.n_bits = NBITS_GACELP;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_the_initial_lsfs_for_a_16_khz_core() {
        let mut plc = PlcEncEvs::zeroed();
        open_plc_enc_evs(&mut plc, 12800);
        assert_eq!(plc.lsf_con, LSF_INIT);
        assert_eq!(
            (plc.t0, plc.t0_4th, plc.calc_onlylsf),
            (L_SUBFR, L_SUBFR, 1)
        );
        open_plc_enc_evs(&mut plc, 16000);
        assert_eq!(plc.last_lsf_ref[3], LSF_INIT[3] + (LSF_INIT[3] >> 2));
    }

    #[test]
    fn guided_plc_is_enabled_only_at_24_4_kbit_s_and_searches_the_pitch_for_voiced_frames() {
        let mut plc = PlcEncEvs::zeroed();
        g_plc_enc_info(&mut plc, 13200, SWB, VOICED_CLAS, GENERIC);
        assert_eq!((plc.enable_gplc, plc.n_bits, plc.calc_onlylsf), (0, 5, 1));
        g_plc_enc_info(&mut plc, 24400, SWB, VOICED_CLAS, GENERIC);
        assert_eq!((plc.enable_gplc, plc.n_bits, plc.calc_onlylsf), (1, 5, 0));
        g_plc_enc_info(&mut plc, 24400, WB, 0, GENERIC);
        assert_eq!((plc.enable_gplc, plc.n_bits, plc.calc_onlylsf), (1, 1, 1));
    }
}
