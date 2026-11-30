//! TS 26.442 `lib_enc/hf_cod_amrwb_fx.c`: AMR-WB IO high-band coding (initialisation).

use crate::evs::cnst::{L_FIR, M};

/// `hf_cod_init_fx`: initialise the high-frequency coding memories.
pub fn hf_cod_init(
    mem_hp400_enc: &mut [i16],
    mem_hf1_enc: &mut [i16],
    mem_syn_hf_enc: &mut [i16],
    mem_hf2_enc: &mut [i16],
    gain_alpha: &mut i16,
) {
    mem_hp400_enc[..6].fill(0);
    mem_hf1_enc[..(L_FIR - 1) as usize].fill(0);
    mem_syn_hf_enc[..M as usize].fill(0);
    mem_hf2_enc[..(L_FIR - 1) as usize].fill(0);
    *gain_alpha = 16384;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_the_memories_and_sets_the_smoothing_gain() {
        let mut hp400 = [1i16; 6];
        let mut hf1 = [1i16; 30];
        let mut syn = [1i16; 16];
        let mut hf2 = [1i16; 30];
        let mut gain = 0;
        hf_cod_init(&mut hp400, &mut hf1, &mut syn, &mut hf2, &mut gain);
        assert!(hp400
            .iter()
            .chain(&hf1)
            .chain(&syn)
            .chain(&hf2)
            .all(|&v| v == 0));
        assert_eq!(gain, 16384);
    }
}
