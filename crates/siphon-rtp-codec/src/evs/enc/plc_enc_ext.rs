//! TS 26.442 `lib_enc/plc_enc_ext.c`: the encoder side of the guided packet loss concealment
//! (initialisation).

use crate::evs::cnst::{L_SUBFR, M};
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
}
