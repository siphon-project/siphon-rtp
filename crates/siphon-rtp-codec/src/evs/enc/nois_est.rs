//! TS 26.442 `lib_enc/nois_est_fx.c`: background noise estimation (initialisation).

use crate::evs::cnst::{E_MIN_FX, NB_BANDS};

/// `noise_est_init_fx`: initialise the noise estimator.
pub fn noise_est_init(
    total_noise: &mut i16,
    first_noise_updt: &mut i16,
    bckr: &mut [i32],
    enr_o: &mut [i32],
    ave_enr: &mut [i32],
    pit_o: &mut i16,
    a_en: &mut i16,
    st_harm_cor_cnt: &mut i16,
    bg_cnt: &mut i16,
    lt_tn_track: &mut i16,
    lt_tn_dist: &mut i16,
    lt_ellp_dist: &mut i16,
    lt_haco_ev: &mut i16,
    low_tn_track_cnt: &mut i16,
    etot_st_est: &mut i16,
    etot_sq_st_est: &mut i16,
) {
    for i in 0..NB_BANDS as usize {
        enr_o[i] = i32::from(E_MIN_FX);
        bckr[i] = i32::from(E_MIN_FX);
        ave_enr[i] = i32::from(E_MIN_FX);
    }
    *pit_o = 0;
    *total_noise = 0;
    *first_noise_updt = 0;
    *a_en = 6;
    *st_harm_cor_cnt = 0;
    *bg_cnt = 0;
    *lt_tn_track = 6554; // .20 in Q15
    *lt_tn_dist = 0;
    *lt_ellp_dist = 0;
    *lt_haco_ev = 13107; // .40 in Q15
    *low_tn_track_cnt = 0;
    *etot_st_est = 5120; // 20.0f in Q8
    *etot_sq_st_est = 1600; // 400 in Q2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_the_band_energies_with_the_minimum() {
        let mut bckr = [9i32; 20];
        let mut enr_o = [9i32; 20];
        let mut ave = [9i32; 20];
        let mut pit_o = 9i16;
        let mut s = [9i16; 12];
        let [a, b, c, d, e, f, g, h, i, j, k, l] = &mut s;
        noise_est_init(
            a, b, &mut bckr, &mut enr_o, &mut ave, &mut pit_o, c, d, e, f, g, h, i, j, k, l,
        );
        assert!(bckr
            .iter()
            .chain(&enr_o)
            .chain(&ave)
            .all(|&v| v == i32::from(E_MIN_FX)));
        assert_eq!(pit_o, 0);
        assert_eq!(s[..2], [0, 0]); // total noise, first update flag
        assert_eq!(s[2], 6); // aEn
        assert_eq!(s[10..], [5120, 1600]);
    }
}
