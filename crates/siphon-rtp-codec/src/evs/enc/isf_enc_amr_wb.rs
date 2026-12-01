//! ISF quantization of the AMR-WB IO mode (TS 26.442 `lib_enc/isf_enc_amr_wb_fx.c`; AMR-WB TS
//! 26.190 §5.2.5: two-stage split-multistage VQ with MA prediction, and the SID_1k75 split VQ of
//! TS 26.192 §5.2).

use crate::evs::cnst::{
    ACELP_6K60, ACELP_8K85, FS_2, ISF_GAP_FX, L_FRAME, M, MAX_32, MU_MA_FX, SID_1K75, SIZE_BK1,
    SIZE_BK2, SIZE_BK21, SIZE_BK21_36B, SIZE_BK22, SIZE_BK22_36B, SIZE_BK23, SIZE_BK23_36B,
    SIZE_BK24, SIZE_BK25,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::int_lsp::int_lsp;
use crate::evs::com::isf_dec_amr_wb::{disf_2s_36b, disf_2s_46b, disf_ns_28b};
use crate::evs::com::lsf_tools::{e_lpc_isf_isp_conversion, lsf_stab, reorder_isf};
use crate::evs::com::math_op::i_mult2;
use crate::evs::enc::gp_clip::gp_clip_test_isf;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    DICO1_ISF_FX, DICO1_NS_28B_FX, DICO21_ISF_36B_FX, DICO21_ISF_46B_FX, DICO22_ISF_36B_FX,
    DICO22_ISF_46B_FX, DICO23_ISF_36B_FX, DICO23_ISF_46B_FX, DICO24_ISF_46B_FX, DICO25_ISF_46B_FX,
    DICO2_ISF_FX, DICO2_NS_28B_FX, DICO3_NS_28B_FX, DICO4_NS_28B_FX, DICO5_NS_28B_FX,
    INDIRECT_DICO1, INTERPOL_ISP_AMR_WB_FX, MEAN_ISF_AMR_WB_FX, MEAN_ISF_NOISE_AMR_WB_FX,
};
use crate::itu::basic_ops::{add, l_add, l_deposit_l, l_mac, l_sub, mult, sub};

// The `IND_*` of the reference's bitstream index enum (`lib_com/cnst_fx.h`) the ISF quantizers
// write, counted from its `IND_CORE` = 0.
const IND_ISF_0_0: i16 = 34;
const IND_ISF_0_1: i16 = 35;
const IND_ISF_0_2: i16 = 36;
const IND_ISF_0_3: i16 = 37;
const IND_ISF_0_4: i16 = 38;
const IND_ISF_1_0: i16 = 39;
const IND_ISF_1_1: i16 = 40;
const IND_ISF_1_2: i16 = 41;
const IND_ISF_1_3: i16 = 42;
const IND_ISF_1_4: i16 = 43;

/// The sizes of the codebooks of the SID_1k75 quantizer (`DICO1_NS_28b` .. `DICO5_NS_28b`).
const DICO1_NS_28B: i16 = 64;
const DICO2_NS_28B: i16 = 64;
const DICO3_NS_28B: i16 = 64;
const DICO4_NS_28B: i16 = 32;
const DICO5_NS_28B: i16 = 32;

/// `N_SURV_MAX`: the most survivors of the first stage.
const N_SURV_MAX: usize = 4;

/// `isf_enc_amr_wb_fx`: quantize the ISFs `isf_new` (Q(x2.56), replaced by the quantized ones) of
/// an AMR-WB IO frame, write their indices to the bitstream list and convert them to ISPs
/// `isp_new` (Q15). A SID_1k75 frame stops there (its A(z) is made by the caller); every other
/// frame also interpolates the ISPs against `st.lsp_old` into the four subframe filters `aq`
/// (`4 * (M + 1)` Q12 coefficients) and gives the ISF stability factor `stab_fac` (Q15).
///
/// The reference is called with `aq` and `stab_fac` NULL for a SID_1k75 frame (`cng_enc_fx.c`),
/// where they are never touched; such a caller passes scratch.
pub fn isf_enc_amr_wb(
    st: &mut EncoderState,
    isf_new: &mut [i16],
    isp_new: &mut [i16],
    aq: &mut [i16],
    stab_fac: &mut i16,
) {
    // ISF quantization of SID frames
    if l_sub(st.core_brate, i32::from(SID_1K75)) == 0 {
        qisf_ns_28b(st, isf_new);

        reorder_isf(isf_new, ISF_GAP_FX, M, FS_2);

        e_lpc_isf_isp_conversion(isf_new, isp_new, M);

        // return if SID frame (conversion to A(z) done in the calling function)
        return;
    }

    // check resonance for pitch clipping algorithm
    gp_clip_test_isf(st.core_brate, isf_new, &mut st.clip_var, 1);

    // ISF quantization of all other frames
    if l_sub(st.core_brate, i32::from(ACELP_6K60)) == 0 {
        qisf_2s_36b(st, isf_new, 4);
    } else if l_sub(st.core_brate, i32::from(ACELP_8K85)) >= 0 {
        qisf_2s_46b(st, isf_new, 4);
    }

    reorder_isf(isf_new, ISF_GAP_FX, M, FS_2);
    // convert quantized ISFs back to ISPs
    e_lpc_isf_isp_conversion(isf_new, isp_new, M);

    // ISP interpolation
    // A(z) calculation
    if st.rate_switching_reset != 0 {
        st.lsf_old[..M as usize].copy_from_slice(&isf_new[..M as usize]);
        st.lsp_old[..M as usize].copy_from_slice(&isp_new[..M as usize]);
    }

    int_lsp(
        L_FRAME,
        &st.lsp_old,
        isp_new,
        aq,
        M,
        &INTERPOL_ISP_AMR_WB_FX,
        1,
    );

    // Calculate ISF stability (distance between old ISF and current ISF)
    *stab_fac = lsf_stab(isf_new, &st.lsf_old, 1, L_FRAME);
}

/// `qisf_ns_28b_fx`: the ISF quantizer of SID frames, five split VQs of the ISFs less their mean.
fn qisf_ns_28b(st: &mut EncoderState, isf: &mut [i16]) {
    let mut indice = [0i16; 5];
    let mut tmp = 0;

    for i in 0..M as usize {
        // isf[i] -= mean_isf_noise_amr_wb[i];
        isf[i] = sub(isf[i], MEAN_ISF_NOISE_AMR_WB_FX[i]);
    }

    indice[0] = sub_vq(&mut isf[0..], &DICO1_NS_28B_FX, 2, DICO1_NS_28B, &mut tmp);
    indice[1] = sub_vq(&mut isf[2..], &DICO2_NS_28B_FX, 3, DICO2_NS_28B, &mut tmp);
    indice[2] = sub_vq(&mut isf[5..], &DICO3_NS_28B_FX, 3, DICO3_NS_28B, &mut tmp);
    indice[3] = sub_vq(&mut isf[8..], &DICO4_NS_28B_FX, 4, DICO4_NS_28B, &mut tmp);
    // First vector has a problem -> do not allow
    indice[4] = add(
        sub_vq(
            &mut isf[12..],
            &DICO5_NS_28B_FX[4..],
            4,
            DICO5_NS_28B - 1,
            &mut tmp,
        ),
        1,
    );

    // write indices to array
    push_indice(st, IND_ISF_0_0, indice[0] as u16, 6);
    push_indice(st, IND_ISF_0_1, indice[1] as u16, 6);
    push_indice(st, IND_ISF_0_2, indice[2] as u16, 6);
    push_indice(st, IND_ISF_0_3, indice[3] as u16, 5);
    push_indice(st, IND_ISF_0_4, indice[4] as u16, 5);

    // decoding the ISFs
    disf_ns_28b(&indice, isf);
}

/// The ISFs less the mean and the MA prediction (`isf[i] -= mean_isf_amr_wb[i] + MU_MA * mem_MA[i]`).
fn subtract_mean_and_prediction(isf: &mut [i16], mem_ma: &[i16]) {
    for i in 0..M as usize {
        let tmp16 = sub(isf[i], MEAN_ISF_AMR_WB_FX[i]);
        isf[i] = sub(tmp16, mult(MU_MA_FX, mem_ma[i]));
    }
}

/// `qisf_2s_36b_fx`: the ISF quantizer of the 6.60 kbit/s frames, a two-stage MA-prediction VQ with
/// split-by-2 in the first stage and split-by-3 in the second; `nb_surv` first-stage survivors
/// (1 to 4) are tried in the second stage.
fn qisf_2s_36b(st: &mut EncoderState, isf: &mut [i16], nb_surv: i16) {
    let mut indice = [0i16; 5];
    let mut tmp_ind = [0i16; 2];
    let mut surv1 = [0i16; N_SURV_MAX]; // indices of survivors from 1st stage
    let mut min_err = 0;
    let mut isf2 = [0i16; M as usize];

    // Subtract mean
    subtract_mean_and_prediction(isf, &st.mem_ma);

    // Quantize ISFs 0 - 8
    vq_stage1(&isf[0..], &DICO1_ISF_FX, 9, SIZE_BK1, &mut surv1, nb_surv);

    let mut distance = MAX_32;
    let nb_surv = nb_surv.min(N_SURV_MAX as i16);

    for &survivor in &surv1[..nb_surv as usize] {
        let tmp16 = i_mult2(survivor, 9) as usize;
        for i in 0..9 {
            // isf2[i] = isf[i] - dico1_isf[i+surv1[k]*9];
            isf2[i] = sub(isf[i], DICO1_ISF_FX[i + tmp16]);
        }

        tmp_ind[0] = sub_vq(
            &mut isf2[0..],
            &DICO21_ISF_36B_FX,
            5,
            SIZE_BK21_36B,
            &mut min_err,
        );
        let mut temp = l_add(min_err, 0);

        tmp_ind[1] = sub_vq(
            &mut isf2[5..],
            &DICO22_ISF_36B_FX,
            4,
            SIZE_BK22_36B,
            &mut min_err,
        );
        temp = l_add(temp, min_err);

        if l_sub(temp, distance) < 0 {
            distance = l_add(temp, 0);
            indice[0] = survivor;
            indice[2..4].copy_from_slice(&tmp_ind);
        }
    }

    // Quantize ISFs 9 - 15
    vq_stage1(&isf[9..], &DICO2_ISF_FX, 7, SIZE_BK2, &mut surv1, nb_surv);

    distance = MAX_32;
    for &survivor in &surv1[..nb_surv as usize] {
        let tmp16 = i_mult2(survivor, 7) as usize;
        for i in 0..7 {
            // isf2[9+i] = isf[9+i] - dico2_isf[i+surv1[k]*7];
            isf2[i + 9] = sub(isf[9 + i], DICO2_ISF_FX[i + tmp16]);
        }

        // The reference searches three dimensions of this seven-dimensional codebook.
        tmp_ind[0] = sub_vq(
            &mut isf2[9..],
            &DICO23_ISF_36B_FX,
            3,
            SIZE_BK23_36B,
            &mut min_err,
        );
        let temp = l_add(min_err, 0);
        if l_sub(temp, distance) < 0 {
            distance = l_add(temp, 0);
            indice[1] = survivor;
            indice[4] = tmp_ind[0];
        }
    }

    // decoding the ISFs
    disf_2s_36b(&mut indice, isf, &mut st.mem_ar, &mut st.mem_ma, 0);

    // write indices to array
    indice[0] = INDIRECT_DICO1[indice[0] as usize]; // Make interoperable with G722.2

    push_indice(st, IND_ISF_0_0, indice[0] as u16, 8);
    push_indice(st, IND_ISF_0_1, indice[1] as u16, 8);
    push_indice(st, IND_ISF_1_0, indice[2] as u16, 7);
    push_indice(st, IND_ISF_1_1, indice[3] as u16, 7);
    push_indice(st, IND_ISF_1_2, indice[4] as u16, 6);
}

/// `qisf_2s_46b_fx`: the ISF quantizer of the other AMR-WB IO frames, a two-stage VQ with split-by-2
/// in the first stage and split-by-5 in the second.
fn qisf_2s_46b(st: &mut EncoderState, isf: &mut [i16], nb_surv: i16) {
    let mut indice = [0i16; 7];
    let mut tmp_ind = [0i16; 5];
    let mut surv1 = [0i16; N_SURV_MAX]; // indices of survivors from 1st stage
    let mut min_err = 0;
    let mut isf2 = [0i16; M as usize];

    // Subtract mean
    subtract_mean_and_prediction(isf, &st.mem_ma);

    // Quantize ISFs 0 - 8
    vq_stage1(&isf[0..], &DICO1_ISF_FX, 9, SIZE_BK1, &mut surv1, nb_surv);

    let mut distance = MAX_32;
    let nb_surv = nb_surv.min(N_SURV_MAX as i16);

    for &survivor in &surv1[..nb_surv as usize] {
        let tmp16 = i_mult2(survivor, 9) as usize;
        for i in 0..9 {
            // isf2[i] = isf[i] - dico1_isf[i+surv1[k]*9];
            isf2[i] = sub(isf[i], DICO1_ISF_FX[i + tmp16]);
        }

        tmp_ind[0] = sub_vq(
            &mut isf2[0..],
            &DICO21_ISF_46B_FX,
            3,
            SIZE_BK21,
            &mut min_err,
        );
        let mut temp = l_add(min_err, 0);
        tmp_ind[1] = sub_vq(
            &mut isf2[3..],
            &DICO22_ISF_46B_FX,
            3,
            SIZE_BK22,
            &mut min_err,
        );
        temp = l_add(temp, min_err);
        tmp_ind[2] = sub_vq(
            &mut isf2[6..],
            &DICO23_ISF_46B_FX,
            3,
            SIZE_BK23,
            &mut min_err,
        );
        temp = l_add(temp, min_err);
        if l_sub(temp, distance) < 0 {
            distance = l_add(temp, 0);
            indice[0] = survivor;
            indice[2..5].copy_from_slice(&tmp_ind[..3]);
        }
    }

    // Quantize ISFs 9 - 15
    vq_stage1(&isf[9..], &DICO2_ISF_FX, 7, SIZE_BK2, &mut surv1, nb_surv);

    distance = MAX_32;
    for &survivor in &surv1[..nb_surv as usize] {
        let tmp16 = i_mult2(survivor, 7) as usize;
        for i in 0..7 {
            // isf2[9+i] = isf[9+i] - dico2_isf[i+surv1[k]*7];
            isf2[i + 9] = sub(isf[9 + i], DICO2_ISF_FX[i + tmp16]);
        }
        tmp_ind[0] = sub_vq(
            &mut isf2[9..],
            &DICO24_ISF_46B_FX,
            3,
            SIZE_BK24,
            &mut min_err,
        );
        let mut temp = l_add(min_err, 0);

        tmp_ind[1] = sub_vq(
            &mut isf2[12..],
            &DICO25_ISF_46B_FX,
            4,
            SIZE_BK25,
            &mut min_err,
        );
        temp = l_add(temp, min_err);

        if l_sub(temp, distance) < 0 {
            distance = l_add(temp, 0);
            indice[1] = survivor;
            indice[5..7].copy_from_slice(&tmp_ind[..2]);
        }
    }

    // decoding the ISFs
    disf_2s_46b(&mut indice, isf, &mut st.mem_ar, &mut st.mem_ma, 0);

    // write indices to array
    indice[0] = INDIRECT_DICO1[indice[0] as usize]; // Make interoperable with G722.2

    push_indice(st, IND_ISF_0_0, indice[0] as u16, 8);
    push_indice(st, IND_ISF_0_1, indice[1] as u16, 8);
    push_indice(st, IND_ISF_1_0, indice[2] as u16, 6);
    push_indice(st, IND_ISF_1_1, indice[3] as u16, 7);
    push_indice(st, IND_ISF_1_2, indice[4] as u16, 7);
    push_indice(st, IND_ISF_1_3, indice[5] as u16, 5);
    push_indice(st, IND_ISF_1_4, indice[6] as u16, 5);
}

/// `VQ_stage1_fx` (a `static` of the reference, public for its oracle): the `surv` codebook vectors (of `dim` words, `dico_size` of them in `dico`)
/// nearest to `x`, best first, into `index`.
pub fn vq_stage1(x: &[i16], dico: &[i16], dim: i16, dico_size: i16, index: &mut [i16], surv: i16) {
    let mut dist_min = [0i32; N_SURV_MAX];
    let surv = surv.max(0) as usize;

    for i in 0..surv {
        dist_min[i] = MAX_32;
        index[i] = i as i16;
    }

    let mut p_dico = 0;
    for i in 0..dico_size {
        let mut dist = l_deposit_l(0);
        for &x_j in &x[..dim as usize] {
            // temp = x[j] - *p_dico++;
            let temp = sub(x_j, dico[p_dico]);
            p_dico += 1;
            // dist += temp * temp;
            dist = l_mac(dist, temp, temp);
        }

        for k in 0..surv {
            if l_sub(dist, dist_min[k]) < 0 {
                for l in (k + 1..surv).rev() {
                    dist_min[l] = dist_min[l - 1];
                    index[l] = index[l - 1];
                }
                dist_min[k] = dist;
                index[k] = i;
                break;
            }
        }
    }
}

/// `sub_VQ_fx` (a `static` of the reference, public for its oracle): the index of the vector of `dico` (`dico_size` of `dim` words) nearest to `x`,
/// with `x` replaced by that vector and the squared distance in `distance`.
pub fn sub_vq(x: &mut [i16], dico: &[i16], dim: i16, dico_size: i16, distance: &mut i32) -> i16 {
    let mut dist_min = MAX_32;
    let mut p_dico = 0;
    let mut index = 0;
    for i in 0..dico_size {
        let mut dist = l_deposit_l(0);
        for &x_j in &x[..dim as usize] {
            // temp = x[j] - *p_dico++;
            let temp = sub(x_j, dico[p_dico]);
            p_dico += 1;
            // dist += temp * temp;
            dist = l_mac(dist, temp, temp);
        }

        if l_sub(dist, dist_min) < 0 {
            dist_min = l_add(dist, 0);
            index = i;
        }
    }

    *distance = dist_min;

    // Reading the selected vector
    let at = i_mult2(index, dim) as usize;
    x[..dim as usize].copy_from_slice(&dico[at..at + dim as usize]);
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_vq_picks_the_nearest_vector_and_replaces_x_by_it() {
        let dico = [0, 0, 10, 10, 100, 100];
        let mut x = [12, 9];
        let mut distance = 0;
        let index = sub_vq(&mut x, &dico, 2, 3, &mut distance);
        assert_eq!((index, x, distance), (1, [10, 10], 2 * (4 + 1)));
    }

    #[test]
    fn sub_vq_keeps_the_first_of_two_equally_near_vectors() {
        let dico = [4, 4, 6, 6];
        let mut x = [5, 5];
        let mut distance = 0;
        assert_eq!(sub_vq(&mut x, &dico, 2, 2, &mut distance), 0);
        assert_eq!(x, [4, 4]);
    }

    #[test]
    fn vq_stage1_lists_the_nearest_vectors_best_first() {
        let dico = [50, 0, 10, 20, 11, 30, 12, 40];
        let mut index = [0; 4];
        vq_stage1(&[10], &dico, 1, 8, &mut index, 3);
        // vectors 50, 0, 10, 20, 11, 30, 12, 40 against 10: nearest are 10 (slot 2), 11 (4), 12 (6)
        assert_eq!(index[..3], [2, 4, 6]);
    }

    #[test]
    fn vq_stage1_with_fewer_vectors_than_survivors_shifts_the_initial_indices_down() {
        // the one vector enters at the front; the starting indices 0, 1 move to the next slots
        let mut index = [9; 4];
        vq_stage1(&[0, 0], &[1, 1], 2, 1, &mut index, 3);
        assert_eq!(index[..3], [0, 0, 1]);
        assert_eq!(index[3], 9, "slots beyond the survivors are left alone");
    }
}
