//! TS 26.442 `lib_enc/reordernorm_fx.c`: reordering of the norm indices of a transient HQ frame
//! (the inverse of `recovernorm_fx`; TS 26.445 §5.3.4.2.2.5).
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::cnst::{NB_SFM, SFM_N_SWB, SFM_N_WB};
use crate::evs::rom::{NORM_ORDER_16, NORM_ORDER_32, NORM_ORDER_48};

/// `reordernorm_fx`: put the quantization indices `ynrm` and the quantized norms `normqlg2` of the
/// `nb_sfm` bands in transient order into `idxbuf` / `normbuf`. The order table is chosen by the
/// band count (48, 32 or 16 kHz layouts; 48 kHz otherwise).
pub fn reordernorm(
    ynrm: &[i16],
    normqlg2: &[i16],
    idxbuf: &mut [i16],
    normbuf: &mut [i16],
    nb_sfm: i16,
) {
    let order: &[i16] = match nb_sfm {
        NB_SFM => &NORM_ORDER_48,
        SFM_N_SWB => &NORM_ORDER_32,
        SFM_N_WB => &NORM_ORDER_16,
        _ => &NORM_ORDER_48,
    };

    // The tables hold NB_SFM, SFM_N_SWB and SFM_N_WB entries: a count beyond the table is outside
    // what the HQ cores code.
    for (i, &position) in order.iter().enumerate().take(nb_sfm.max(0) as usize) {
        idxbuf[i] = ynrm[position as usize];
        normbuf[i] = normqlg2[position as usize];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::recovernorm::recovernorm;
    use crate::evs::rom::DICNLG2;

    #[test]
    fn the_reordering_is_undone_by_recovernorm_for_every_layout() {
        for nb_sfm in [NB_SFM, SFM_N_SWB, SFM_N_WB] {
            let bands = nb_sfm as usize;
            let mut ynrm = [0i16; NB_SFM as usize];
            let mut normqlg2 = [0i16; NB_SFM as usize];
            for i in 0..bands {
                ynrm[i] = (i as i16 * 7 + 3) % 40;
                normqlg2[i] = DICNLG2[ynrm[i] as usize];
            }
            let mut idxbuf = [0i16; NB_SFM as usize];
            let mut normbuf = [0i16; NB_SFM as usize];
            reordernorm(&ynrm, &normqlg2, &mut idxbuf, &mut normbuf, nb_sfm);
            let mut back_ynrm = [0i16; NB_SFM as usize];
            let mut back_normqlg2 = [0i16; NB_SFM as usize];
            recovernorm(&idxbuf, &mut back_ynrm, &mut back_normqlg2, nb_sfm);
            assert_eq!(back_ynrm[..bands], ynrm[..bands]);
            assert_eq!(back_normqlg2[..bands], normqlg2[..bands]);
        }
    }

    #[test]
    fn an_unknown_band_count_uses_the_48_khz_order() {
        let ynrm: [i16; NB_SFM as usize] = std::array::from_fn(|i| i as i16);
        let normqlg2 = ynrm;
        let mut idxbuf = [0i16; NB_SFM as usize];
        let mut normbuf = [0i16; NB_SFM as usize];
        reordernorm(&ynrm, &normqlg2, &mut idxbuf, &mut normbuf, 10);
        assert_eq!(idxbuf[..10], NORM_ORDER_48[..10]);
    }
}
