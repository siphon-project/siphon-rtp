//! `lsf_syn_mem_backup_fx` and `lsf_syn_mem_restore_fx` (TS 26.442 `lib_com/lsf_tools_fx.c`): the
//! encoder's backup of the LSF quantiser and synthesis filter memories before a frame is
//! quantised, and their restore when a PPP frame of SC-VBR has to be coded again (SC-VBR).

use crate::evs::cnst::M;
use crate::evs::enc::state::EncoderState;

/// The backups `lsf_syn_mem_backup_fx` writes, in the reference's argument order. The `LPDmem`
/// argument of the reference is always the state's own `LPDmem`.
pub struct LsfSynMemBackup<'a> {
    /// `btilt_code_fx`: tilt code.
    pub btilt_code: &'a mut i16,
    /// `gc_threshold_fx`.
    pub gc_threshold: &'a mut i32,
    /// `clip_var_bck_fx`: the six words of the pitch clipping memory.
    pub clip_var_bck: &'a mut [i16],
    /// `next_force_sf_bck_fx`.
    pub next_force_sf_bck: &'a mut i16,
    /// `clip_var`: first word of the pitch clipping memory.
    pub clip_var: &'a mut i16,
    /// `mem_AR`: quantiser memory for the AR model.
    pub mem_ar: &'a mut [i16],
    /// `mem_MA`: quantiser memory for the MA model.
    pub mem_ma: &'a mut [i16],
    /// `lsp_new_bck`.
    pub lsp_new_bck: &'a mut [i16],
    /// `lsf_new_bck`.
    pub lsf_new_bck: &'a mut [i16],
    /// `lsp_mid_bck`.
    pub lsp_mid_bck: &'a mut [i16],
    /// `mCb1`: counter for stationary frames after a transition frame.
    pub m_cb1: &'a mut i16,
    /// `Bin_E`: FFT bin energy, 128 x 2 sets.
    pub bin_e: &'a mut [i32],
    /// `Bin_E_old`: FFT bin energy, 128.
    pub bin_e_old: &'a mut [i32],
    /// `mem_syn_bck`: synthesis filter memory.
    pub mem_syn_bck: &'a mut [i16],
    /// `mem_w0_bck`: memory of the weighting filter.
    pub mem_w0_bck: &'a mut i16,
    /// `streaklimit`.
    pub streaklimit: &'a mut i16,
    /// `pstreaklen`.
    pub pstreaklen: &'a mut i16,
}

/// `lsf_syn_mem_backup_fx`: copy the LSF quantiser memories, the FFT bin energies and the
/// synthesis filter memories of `st`, and the vectors `lsp_new`, `lsf_new` and `lsp_mid`, into
/// `backup`.
pub fn lsf_syn_mem_backup(
    st: &EncoderState,
    lsp_new: &[i16],
    lsf_new: &[i16],
    lsp_mid: &[i16],
    backup: &mut LsfSynMemBackup,
) {
    *backup.clip_var = st.clip_var[0];

    for i in 0..M as usize {
        backup.mem_ar[i] = st.mem_ar[i];
        backup.mem_ma[i] = st.mem_ma[i];
        backup.lsp_new_bck[i] = lsp_new[i];
        backup.lsf_new_bck[i] = lsf_new[i];
        backup.lsp_mid_bck[i] = lsp_mid[i];
    }

    *backup.m_cb1 = st.m_cb1;
    *backup.streaklimit = st.streaklimit;
    *backup.pstreaklen = st.pstreaklen;

    backup.bin_e[..st.bin_e.len()].copy_from_slice(&st.bin_e);
    backup.bin_e_old[..st.bin_e_old.len()].copy_from_slice(&st.bin_e_old);

    // back-up memories
    backup.mem_syn_bck[..M as usize].copy_from_slice(&st.lp_dmem.mem_syn);
    *backup.mem_w0_bck = st.lp_dmem.mem_w0;

    *backup.btilt_code = st.lp_dmem.tilt_code;
    *backup.gc_threshold = st.lp_dmem.gc_threshold;
    backup.clip_var_bck[..6].copy_from_slice(&st.clip_var);
    *backup.next_force_sf_bck = st.next_force_safety_net;
}

/// The values `lsf_syn_mem_backup_fx` backs up (the reference's locals of `acelp_core_enc_fx`),
/// as one owned value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsfSynMemBackupValues {
    /// `tilt_code_bck_fx`.
    pub btilt_code: i16,
    /// `gc_threshold_bck_fx`.
    pub gc_threshold: i32,
    /// `clip_var_bck_fx`: the six words of the pitch clipping memory.
    pub clip_var_bck: [i16; 6],
    /// `next_force_sf_bck_fx`.
    pub next_force_sf_bck: i16,
    /// `clip_var_fx`: first word of the pitch clipping memory.
    pub clip_var: i16,
    /// `mem_AR_fx`.
    pub mem_ar: [i16; M as usize],
    /// `mem_MA_fx`.
    pub mem_ma: [i16; M as usize],
    /// `lsp_new_bck_fx`.
    pub lsp_new_bck: [i16; M as usize],
    /// `lsf_new_bck_fx`.
    pub lsf_new_bck: [i16; M as usize],
    /// `lsp_mid_bck_fx`.
    pub lsp_mid_bck: [i16; M as usize],
    /// `mCb1_fx`.
    pub m_cb1: i16,
    /// `Bin_E_fx`.
    pub bin_e: [i32; 256],
    /// `Bin_E_old_fx`.
    pub bin_e_old: [i32; 128],
    /// `mem_syn_bck_fx`.
    pub mem_syn_bck: [i16; M as usize],
    /// `mem_w0_bck_fx`.
    pub mem_w0_bck: i16,
    /// `streaklimit_fx`.
    pub streaklimit: i16,
    /// `pstreaklen_fx`.
    pub pstreaklen: i16,
}

impl LsfSynMemBackupValues {
    /// [`lsf_syn_mem_backup`] of `st` and the vectors `lsp_new`, `lsf_new` and `lsp_mid`.
    #[must_use]
    pub fn take(st: &EncoderState, lsp_new: &[i16], lsf_new: &[i16], lsp_mid: &[i16]) -> Self {
        let mut values = Self {
            btilt_code: 0,
            gc_threshold: 0,
            clip_var_bck: [0; 6],
            next_force_sf_bck: 0,
            clip_var: 0,
            mem_ar: [0; M as usize],
            mem_ma: [0; M as usize],
            lsp_new_bck: [0; M as usize],
            lsf_new_bck: [0; M as usize],
            lsp_mid_bck: [0; M as usize],
            m_cb1: 0,
            bin_e: [0; 256],
            bin_e_old: [0; 128],
            mem_syn_bck: [0; M as usize],
            mem_w0_bck: 0,
            streaklimit: 0,
            pstreaklen: 0,
        };
        lsf_syn_mem_backup(
            st,
            lsp_new,
            lsf_new,
            lsp_mid,
            &mut LsfSynMemBackup {
                btilt_code: &mut values.btilt_code,
                gc_threshold: &mut values.gc_threshold,
                clip_var_bck: &mut values.clip_var_bck,
                next_force_sf_bck: &mut values.next_force_sf_bck,
                clip_var: &mut values.clip_var,
                mem_ar: &mut values.mem_ar,
                mem_ma: &mut values.mem_ma,
                lsp_new_bck: &mut values.lsp_new_bck,
                lsf_new_bck: &mut values.lsf_new_bck,
                lsp_mid_bck: &mut values.lsp_mid_bck,
                m_cb1: &mut values.m_cb1,
                bin_e: &mut values.bin_e,
                bin_e_old: &mut values.bin_e_old,
                mem_syn_bck: &mut values.mem_syn_bck,
                mem_w0_bck: &mut values.mem_w0_bck,
                streaklimit: &mut values.streaklimit,
                pstreaklen: &mut values.pstreaklen,
            },
        );
        values
    }
}

/// `lsf_syn_mem_restore_fx`: put the backup `backup` of the LSF quantiser and synthesis filter
/// memories back into `st` and the backed up `lsp_new`, `lsf_new` and `lsp_mid` into the
/// vectors, so that the frame can be quantised and coded again.
pub fn lsf_syn_mem_restore(
    st: &mut EncoderState,
    backup: &LsfSynMemBackupValues,
    lsp_new: &mut [i16],
    lsf_new: &mut [i16],
    lsp_mid: &mut [i16],
) {
    // restore lsf memories
    st.clip_var[0] = backup.clip_var;

    for i in 0..M as usize {
        st.mem_ar[i] = backup.mem_ar[i];
        st.mem_ma[i] = backup.mem_ma[i];
        lsp_new[i] = backup.lsp_new_bck[i];
        lsf_new[i] = backup.lsf_new_bck[i];
        lsp_mid[i] = backup.lsp_mid_bck[i];
    }

    st.m_cb1 = backup.m_cb1;
    st.streaklimit = backup.streaklimit;
    st.pstreaklen = backup.pstreaklen;

    let bin_e_len = st.bin_e.len();
    st.bin_e.copy_from_slice(&backup.bin_e[..bin_e_len]);
    let bin_e_old_len = st.bin_e_old.len();
    st.bin_e_old
        .copy_from_slice(&backup.bin_e_old[..bin_e_old_len]);

    // restoring memories
    st.lp_dmem.mem_w0 = backup.mem_w0_bck;

    st.lp_dmem.mem_syn[..M as usize].copy_from_slice(&backup.mem_syn_bck);

    st.lp_dmem.tilt_code = backup.btilt_code;
    st.lp_dmem.gc_threshold = backup.gc_threshold;
    st.clip_var.copy_from_slice(&backup.clip_var_bck);
    st.next_force_safety_net = backup.next_force_sf_bck;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restore_puts_every_backed_up_memory_back() {
        let mut st = Box::new(EncoderState::zeroed());
        st.clip_var = [1, 2, 3, 4, 5, 6];
        st.mem_ar = [7; 16];
        st.mem_ma = [8; 16];
        st.m_cb1 = 9;
        st.streaklimit = 10;
        st.pstreaklen = 11;
        st.bin_e[255] = 12;
        st.bin_e_old[127] = 13;
        st.lp_dmem.mem_syn = [14; 16];
        st.lp_dmem.mem_w0 = 15;
        st.lp_dmem.tilt_code = 16;
        st.lp_dmem.gc_threshold = 17;
        st.next_force_safety_net = 1;
        let backup = LsfSynMemBackupValues::take(&st, &[18; 16], &[19; 16], &[20; 16]);

        // the quantiser and the coder change everything
        st.clip_var = [0; 6];
        st.mem_ar = [0; 16];
        st.mem_ma = [0; 16];
        st.m_cb1 = 0;
        st.streaklimit = 0;
        st.pstreaklen = 0;
        st.bin_e = [0; 256];
        st.bin_e_old = [0; 128];
        st.lp_dmem.mem_syn = [0; 16];
        st.lp_dmem.mem_w0 = 0;
        st.lp_dmem.tilt_code = 0;
        st.lp_dmem.gc_threshold = 0;
        st.next_force_safety_net = 0;
        let (mut lsp_new, mut lsf_new, mut lsp_mid) = ([0i16; 16], [0i16; 16], [0i16; 16]);

        lsf_syn_mem_restore(&mut st, &backup, &mut lsp_new, &mut lsf_new, &mut lsp_mid);

        assert_eq!(st.clip_var, [1, 2, 3, 4, 5, 6]);
        assert_eq!((st.mem_ar[15], st.mem_ma[0]), (7, 8));
        assert_eq!((lsp_new[3], lsf_new[3], lsp_mid[3]), (18, 19, 20));
        assert_eq!((st.m_cb1, st.streaklimit, st.pstreaklen), (9, 10, 11));
        assert_eq!((st.bin_e[255], st.bin_e_old[127]), (12, 13));
        assert_eq!(
            (
                st.lp_dmem.mem_syn[0],
                st.lp_dmem.mem_w0,
                st.lp_dmem.tilt_code,
                st.lp_dmem.gc_threshold
            ),
            (14, 15, 16, 17)
        );
        assert_eq!(st.next_force_safety_net, 1);
    }

    #[test]
    fn copies_every_memory_of_the_state() {
        let mut st = Box::new(EncoderState::zeroed());
        st.clip_var = [1, 2, 3, 4, 5, 6];
        st.mem_ar = [7; 16];
        st.mem_ma = [8; 16];
        st.m_cb1 = 9;
        st.streaklimit = 10;
        st.pstreaklen = 11;
        st.bin_e[255] = 12;
        st.bin_e_old[127] = 13;
        st.lp_dmem.mem_syn = [14; 16];
        st.lp_dmem.mem_w0 = 15;
        st.lp_dmem.tilt_code = 16;
        st.lp_dmem.gc_threshold = 17;
        st.next_force_safety_net = 1;
        let (lsp_new, lsf_new, lsp_mid) = ([18i16; 16], [19i16; 16], [20i16; 16]);

        let (mut btilt_code, mut gc_threshold, mut clip_var_bck) = (0, 0, [0i16; 6]);
        let (mut next_force, mut clip_var) = (0, 0);
        let (mut mem_ar, mut mem_ma) = ([0i16; 16], [0i16; 16]);
        let (mut lsp_new_bck, mut lsf_new_bck, mut lsp_mid_bck) =
            ([0i16; 16], [0i16; 16], [0i16; 16]);
        let (mut m_cb1, mut bin_e, mut bin_e_old) = (0, [0i32; 256], [0i32; 128]);
        let (mut mem_syn_bck, mut mem_w0_bck) = ([0i16; 16], 0);
        let (mut streaklimit, mut pstreaklen) = (0, 0);
        lsf_syn_mem_backup(
            &st,
            &lsp_new,
            &lsf_new,
            &lsp_mid,
            &mut LsfSynMemBackup {
                btilt_code: &mut btilt_code,
                gc_threshold: &mut gc_threshold,
                clip_var_bck: &mut clip_var_bck,
                next_force_sf_bck: &mut next_force,
                clip_var: &mut clip_var,
                mem_ar: &mut mem_ar,
                mem_ma: &mut mem_ma,
                lsp_new_bck: &mut lsp_new_bck,
                lsf_new_bck: &mut lsf_new_bck,
                lsp_mid_bck: &mut lsp_mid_bck,
                m_cb1: &mut m_cb1,
                bin_e: &mut bin_e,
                bin_e_old: &mut bin_e_old,
                mem_syn_bck: &mut mem_syn_bck,
                mem_w0_bck: &mut mem_w0_bck,
                streaklimit: &mut streaklimit,
                pstreaklen: &mut pstreaklen,
            },
        );
        assert_eq!(clip_var, 1);
        assert_eq!(clip_var_bck, [1, 2, 3, 4, 5, 6]);
        assert_eq!((mem_ar[15], mem_ma[0]), (7, 8));
        assert_eq!(
            (lsp_new_bck[3], lsf_new_bck[3], lsp_mid_bck[3]),
            (18, 19, 20)
        );
        assert_eq!((m_cb1, streaklimit, pstreaklen), (9, 10, 11));
        assert_eq!((bin_e[255], bin_e_old[127]), (12, 13));
        assert_eq!(
            (mem_syn_bck[0], mem_w0_bck, btilt_code, gc_threshold),
            (14, 15, 16, 17)
        );
        assert_eq!(next_force, 1);
    }
}
