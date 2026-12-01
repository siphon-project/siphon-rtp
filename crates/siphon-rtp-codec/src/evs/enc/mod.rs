//! The EVS encoder (TS 26.442 `lib_enc`), one Rust file per reference source file.

pub mod cor_shif;
pub mod core_enc_init;
pub mod core_enc_reconf;
pub mod enc_gen_voic_rf;
pub mod fd_cng_enc;
pub mod find_wsp;
pub mod gp_clip;
pub mod hf_cod_amrwb;
pub mod igf_enc;
pub mod igf_scf_enc;
pub mod init_enc;
pub mod lp_exc_e;
pub mod mdct_selector;
pub mod nois_est;
pub mod pit_enc;
pub mod pitch_ol;
pub mod plc_enc_ext;
pub mod scale_enc;
pub mod state;
pub mod swb_tbe_enc;
pub mod transient_detection;
pub mod updt_tar;
pub mod vad;
pub mod vad_proc;
