//! TS 26.442 `lib_enc/tfa_enc.c`: the temporal flatness adjustment's envelope of the SHB target
//! (`tfaCalcEnv_fx`).
//!
//! `Overflow` and `Carry`: nothing here reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::cnst::{L_TEC_TFA_SUBFR16K, N_TEC_TFA_SUBFR};
use crate::itu::stl2009::l_mac0;

/// `tfaCalcEnv_fx`: the energies `enr[0..N_TEC_TFA_SUBFR]` of the consecutive `L_TEC_TFA_SUBFR16k`
/// sample sub-frames of the SHB target `shb_speech`.
pub fn tfa_calc_env(shb_speech: &[i16], enr: &mut [i32]) {
    let mut k = 0usize;
    for energy in enr.iter_mut().take(N_TEC_TFA_SUBFR as usize) {
        *energy = 0;
        for _ in 0..L_TEC_TFA_SUBFR16K {
            *energy = l_mac0(*energy, shb_speech[k], shb_speech[k]);
            k += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_sub_frame_energy_sums_its_own_samples() {
        let mut speech = [0i16; 320];
        speech[0] = 3;
        speech[19] = -4;
        speech[20] = 5;
        speech[319] = 7;
        let mut enr = [99i32; 16];
        tfa_calc_env(&speech, &mut enr);
        assert_eq!(enr[0], 9 + 16);
        assert_eq!(enr[1], 25);
        assert_eq!(enr[15], 49);
        assert!(enr[2..15].iter().all(|&energy| energy == 0));
    }
}
