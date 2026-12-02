/* build-flags: -Wl,--wrap=analysisCldfbEncoder_fx -Wl,--wrap=resetFdCngEnc -Wl,--wrap=perform_noise_estimation_enc -Wl,--wrap=calcLoEnvCheckCorrHiLo_Fix -Wl,--wrap=RunTransientDetection -Wl,--wrap=GetTCXAvgTemporalFlatnessMeasure -Wl,--wrap=analy_lp_fx -Wl,--wrap=StableHighPitchDetect_fx -Wl,--wrap=pitch_ol2_fx -Wl,--wrap=find_tilt_fx -Wl,--wrap=find_uv_fx -Wl,--wrap=signal_clas_fx -Wl,--wrap=speech_music_classif_fx -Wl,--wrap=wb_pre_proc_fx -Wl,--wrap=stat_noise_uv_enc_fx -Wl,--wrap=update_average_rate_fx -Wl,--wrap=detect_transient_fx -Wl,--wrap=core_coder_mode_switch -Wl,--wrap=SetTCXModeInfo -Wl,--wrap=tecEnc_TBE_fx -Wl,--wrap=set_TEC_TFA_code_fx */
/* Trace of the encoder's signal classification functions in a real run (the classif bundle of the
 * EVS 7.2/8.0 encoder).
 *
 *   fn_enc_classif_trace run TRACE_FILE MAX_FRAMES <EVS_cod arguments>
 *
 * Runs the reference encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`,
 * unchanged) over a vector and, for every recorded call of the functions wrapped above (link-time
 * wraps), appends one line to TRACE_FILE:
 *
 *     fn=NAME arg=v,v ... [in.<state field>=v,v ...] -> arg=v,v ... [st.<state field>=v,v ...]
 *
 * the inputs and (for a function taking the encoder state, or whose arguments are fields of it) the
 * whole state before the call, then the outputs and the whole state after it, in the format of
 * enc_state_dump.h. The inputs are what the encoder really feeds the function. The calls of the
 * first CLASSIF_FIRST frames (default 6) and of every CLASSIF_STRIDE-th frame after (default 7) are
 * recorded; the run stops after MAX_FRAMES frames. The encoder's own console output is discarded.
 *
 * Buffers that the reference reads before their start (a pointer into a larger buffer) are
 * printed from the first sample it can reach, with the offset of the reference's pointer in
 * `<name>_at`. */
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static int trace_fd = -1, null_fd = -1;
static long trace_max_frames, trace_first = 6, trace_stride = 7;
static Encoder_State_fx *current_state;
static int line_open; /* a recorded call is running: calls it makes itself are not recorded */

static int recording(void)
{
    if (frame >= trace_max_frames) {
        fflush(stdout);
        exit(0);
    }
    return !line_open && (frame < trace_first || frame % trace_stride == 0);
}

static void begin(const char *name)
{
    fflush(stdout);
    dup2(trace_fd, 1);
    line_open = 1;
    printf("fn=%s", name);
}

static void finish(void)
{
    printf("\n");
    fflush(stdout);
    dup2(null_fd, 1);
    line_open = 0;
}

static void state_in(Encoder_State_fx *st) { rd_record_cldfb(st); rd_dump_EncoderState(" in.", st); }
static void state_out(Encoder_State_fx *st) { rd_record_cldfb(st); rd_dump_EncoderState(" st.", st); }

/* the state this call belongs to: the encoder calls everything with the one state of the run */
static int same_state(const void *inside)
{
    const char *base = (const char *)current_state;
    return current_state && (const char *)inside >= base && (const char *)inside < base + sizeof(Encoder_State_fx);
}

/* ---- CLDFB analysis ---- */
void __real_analysisCldfbEncoder_fx(Encoder_State_fx *st_fx, const Word16 *timeIn, Word32 realBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word32 imagBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX],
                                    Word16 realBuffer16[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word16 imagBuffer16[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word32 enerBuffSum[CLDFB_NO_CHANNELS_MAX],
                                    Word16 *enerBuffSum_exp, CLDFB_SCALE_FACTOR *scale);
void __wrap_analysisCldfbEncoder_fx(Encoder_State_fx *st_fx, const Word16 *timeIn, Word32 realBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word32 imagBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX],
                                    Word16 realBuffer16[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word16 imagBuffer16[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word32 enerBuffSum[CLDFB_NO_CHANNELS_MAX],
                                    Word16 *enerBuffSum_exp, CLDFB_SCALE_FACTOR *scale)
{
    int rec = recording();
    Word16 channels = st_fx->cldfbAna_Fx->no_channels;
    Word16 scale_in[5] = {scale->lb_scale, scale->lb_scale16, scale->ov_lb_scale, scale->hb_scale, scale->ov_hb_scale};
    if (rec) {
        begin("analysisCldfbEncoder_fx");
        put16("time_in", timeIn, channels * CLDFB_NO_COL_MAX);
        put16("scale", scale_in, 5);
        put1("exp", *enerBuffSum_exp);
        state_in(st_fx);
    }
    __real_analysisCldfbEncoder_fx(st_fx, timeIn, realBuffer, imagBuffer, realBuffer16, imagBuffer16, enerBuffSum, enerBuffSum_exp, scale);
    if (rec) {
        Word16 scale_out[5] = {scale->lb_scale, scale->lb_scale16, scale->ov_lb_scale, scale->hb_scale, scale->ov_hb_scale};
        arrow();
        for (int i = 0; i < CLDFB_NO_COL_MAX; i++) {
            char name[24];
            snprintf(name, sizeof(name), "real%d", i); put32(name, realBuffer[i], channels);
            snprintf(name, sizeof(name), "imag%d", i); put32(name, imagBuffer[i], channels);
            snprintf(name, sizeof(name), "real16_%d", i); put16(name, realBuffer16[i], channels);
            snprintf(name, sizeof(name), "imag16_%d", i); put16(name, imagBuffer16[i], channels);
        }
        put32("ener", enerBuffSum, channels);
        put1("exp", *enerBuffSum_exp);
        put16("scale", scale_out, 5);
        state_out(st_fx);
        finish();
    }
}

/* ---- FD-CNG ---- */
void __real_resetFdCngEnc(Encoder_State_fx *st);
void __wrap_resetFdCngEnc(Encoder_State_fx *st)
{
    int rec = recording();
    current_state = st;
    if (rec) { begin("resetFdCngEnc"); state_in(st); }
    __real_resetFdCngEnc(st);
    if (rec) { arrow(); state_out(st); finish(); }
}

void __real_perform_noise_estimation_enc(Word32 *band_energies, Word16 exp_band_energies, Word32 *enerBuffer, Word16 enerBuffer_exp, HANDLE_FD_CNG_ENC st);
void __wrap_perform_noise_estimation_enc(Word32 *band_energies, Word16 exp_band_energies, Word32 *enerBuffer, Word16 enerBuffer_exp, HANDLE_FD_CNG_ENC st)
{
    int rec = recording() && current_state && current_state->hFdCngEnc_fx == st;
    if (rec) {
        begin("perform_noise_estimation_enc");
        put32("band_energies", band_energies, 2 * NB_BANDS); put1("band_exp", exp_band_energies);
        put32("ener_buffer", enerBuffer, CLDFB_NO_CHANNELS_MAX); put1("ener_exp", enerBuffer_exp);
        state_in(current_state);
    }
    __real_perform_noise_estimation_enc(band_energies, exp_band_energies, enerBuffer, enerBuffer_exp, st);
    if (rec) { arrow(); state_out(current_state); finish(); }
}

/* ---- TEC ---- */
void __real_calcLoEnvCheckCorrHiLo_Fix(Word16 noCols, Word16 *pFreqBandTable, Word16 *loBuffer_Fix, Word16 *loTempEnv_Fix, Word16 *loTempEnv_ns_Fix, Word16 *hiTempEnvOrig_Fix, Word16 *corrFlag);
void __wrap_calcLoEnvCheckCorrHiLo_Fix(Word16 noCols, Word16 *pFreqBandTable, Word16 *loBuffer_Fix, Word16 *loTempEnv_Fix, Word16 *loTempEnv_ns_Fix, Word16 *hiTempEnvOrig_Fix, Word16 *corrFlag)
{
    int rec = recording();
    if (rec) {
        begin("calcLoEnvCheckCorrHiLo_Fix");
        put1("no_cols", noCols); put16("freq", pFreqBandTable, 2); put16("lo_buffer", loBuffer_Fix, 31); put16("hi_temp_env", hiTempEnvOrig_Fix, 27);
    }
    __real_calcLoEnvCheckCorrHiLo_Fix(noCols, pFreqBandTable, loBuffer_Fix, loTempEnv_Fix, loTempEnv_ns_Fix, hiTempEnvOrig_Fix, corrFlag);
    if (rec) {
        arrow();
        put16("lo_buffer", loBuffer_Fix, 31); put16("lo_temp_env", loTempEnv_Fix, noCols); put16("lo_temp_env_ns", loTempEnv_ns_Fix, noCols);
        put16("hi_temp_env", hiTempEnvOrig_Fix, 27); put1("corr_flag", *corrFlag);
        finish();
    }
}

void __real_tecEnc_TBE_fx(Word16 *corrFlag, const Word16 *voicing, Word16 coder_type);
void __wrap_tecEnc_TBE_fx(Word16 *corrFlag, const Word16 *voicing, Word16 coder_type)
{
    int rec = recording();
    if (rec) { begin("tecEnc_TBE_fx"); put1("corr_flag", *corrFlag); put16("voicing", voicing, 3); put1("coder_type", coder_type); }
    __real_tecEnc_TBE_fx(corrFlag, voicing, coder_type);
    if (rec) { arrow(); put1("corr_flag", *corrFlag); finish(); }
}

void __real_set_TEC_TFA_code_fx(const Word16 corrFlag, Word16 *tec_flag, Word16 *tfa_flag);
void __wrap_set_TEC_TFA_code_fx(const Word16 corrFlag, Word16 *tec_flag, Word16 *tfa_flag)
{
    int rec = recording();
    if (rec) { begin("set_TEC_TFA_code_fx"); put1("corr_flag", corrFlag); put1("tec_flag", *tec_flag); put1("tfa_flag", *tfa_flag); }
    __real_set_TEC_TFA_code_fx(corrFlag, tec_flag, tfa_flag);
    if (rec) { arrow(); put1("tec_flag", *tec_flag); put1("tfa_flag", *tfa_flag); finish(); }
}

/* ---- transient detection ---- */
void __real_RunTransientDetection(Word16 const *input, Word16 nSamplesAvailable, struct TransientDetection *pTransientDetection);
void __wrap_RunTransientDetection(Word16 const *input, Word16 nSamplesAvailable, struct TransientDetection *pTransientDetection)
{
    int rec = recording() && same_state(pTransientDetection);
    if (rec) { begin("RunTransientDetection"); put16("input", input, nSamplesAvailable); put1("n", nSamplesAvailable); state_in(current_state); }
    __real_RunTransientDetection(input, nSamplesAvailable, pTransientDetection);
    if (rec) { arrow(); state_out(current_state); finish(); }
}

Word16 __real_GetTCXAvgTemporalFlatnessMeasure(struct TransientDetection const *pTransientDetection, Word16 nCurrentSubblocks, Word16 nPrevSubblocks);
Word16 __wrap_GetTCXAvgTemporalFlatnessMeasure(struct TransientDetection const *pTransientDetection, Word16 nCurrentSubblocks, Word16 nPrevSubblocks)
{
    int rec = recording() && same_state(pTransientDetection);
    if (rec) { begin("GetTCXAvgTemporalFlatnessMeasure"); put1("n_current", nCurrentSubblocks); put1("n_prev", nPrevSubblocks); state_in(current_state); }
    Word16 result = __real_GetTCXAvgTemporalFlatnessMeasure(pTransientDetection, nCurrentSubblocks, nPrevSubblocks);
    if (rec) { arrow(); put1("ret", result); finish(); }
    return result;
}

void __real_SetTCXModeInfo(Encoder_State_fx *st, struct TransientDetection const *pTransientDetection, Word16 *tcxModeOverlap);
void __wrap_SetTCXModeInfo(Encoder_State_fx *st, struct TransientDetection const *pTransientDetection, Word16 *tcxModeOverlap)
{
    int rec = recording() && (const void *)pTransientDetection == (const void *)&st->transientDetection && tcxModeOverlap == &st->tcx_cfg.tcx_curr_overlap_mode;
    if (rec) { begin("SetTCXModeInfo"); state_in(st); }
    __real_SetTCXModeInfo(st, pTransientDetection, tcxModeOverlap);
    if (rec) { arrow(); state_out(st); finish(); }
}

Word16 __real_detect_transient_fx(const Word16 *in_fx, const Word16 L, const Word16 coder_type, Word16 Q_new, Encoder_State_fx *st_fx);
Word16 __wrap_detect_transient_fx(const Word16 *in_fx, const Word16 L, const Word16 coder_type, Word16 Q_new, Encoder_State_fx *st_fx)
{
    int rec = recording();
    if (rec) { begin("detect_transient_fx"); put16("input", in_fx, L); put1("l", L); put1("coder_type", coder_type); put1("q_new", Q_new); state_in(st_fx); }
    Word16 result = __real_detect_transient_fx(in_fx, L, coder_type, Q_new, st_fx);
    if (rec) { arrow(); put1("ret", result); state_out(st_fx); finish(); }
    return result;
}

/* ---- LP analysis, pitch ---- */
void __real_analy_lp_fx(const Word16 speech[], const Word16 L_frame, const Word16 L_look, Word32 *ener, Word16 A[], Word16 epsP_h[], Word16 epsP_l[], Word16 lsp_new[], Word16 lsp_mid[], Word16 lsp_old[],
                        const Word16 Top[2], const Word16 Tnc[2], const Word32 Core_sr, Word16 Q_new, Word16 *Q_r);
void __wrap_analy_lp_fx(const Word16 speech[], const Word16 L_frame, const Word16 L_look, Word32 *ener, Word16 A[], Word16 epsP_h[], Word16 epsP_l[], Word16 lsp_new[], Word16 lsp_mid[], Word16 lsp_old[],
                        const Word16 Top[2], const Word16 Tnc[2], const Word32 Core_sr, Word16 Q_new, Word16 *Q_r)
{
    enum { BEFORE = 256 };
    int rec = recording();
    int subframes = L_frame / L_SUBFR;
    if (rec) {
        begin("analy_lp_fx");
        put16("speech", speech - BEFORE, BEFORE + L_frame + L_look); put1("speech_at", BEFORE);
        put1("l_frame", L_frame); put1("l_look", L_look); put16("top", Top, 2); put16("tnc", Tnc, 2); put1("core_sr", Core_sr); put1("q_new", Q_new);
        put16("lsp_old", lsp_old, M); put16("q_r", Q_r, 2);
    }
    __real_analy_lp_fx(speech, L_frame, L_look, ener, A, epsP_h, epsP_l, lsp_new, lsp_mid, lsp_old, Top, Tnc, Core_sr, Q_new, Q_r);
    if (rec) {
        arrow();
        put32("ener", ener, 1); put16("a", A, subframes * (M + 1)); put16("eps_p_h", epsP_h, M + 1); put16("eps_p_l", epsP_l, M + 1);
        put16("lsp_new", lsp_new, M); put16("lsp_mid", lsp_mid, M); put16("lsp_old", lsp_old, M); put16("q_r", Q_r, 2);
        finish();
    }
}

void __real_StableHighPitchDetect_fx(Word16 *flag_spitch, Word16 pitch[], const Word16 voicing[], const Word16 wsp[], const Word16 localVAD, Word16 *voicing_sm, Word16 *voicing0_sm, Word16 *LF_EnergyRatio_sm,
                                     Word16 *predecision_flag, Word32 *diff_sm, Word32 *energy_sm, Word16 Q_new, Word16 EspecdB[]);
void __wrap_StableHighPitchDetect_fx(Word16 *flag_spitch, Word16 pitch[], const Word16 voicing[], const Word16 wsp[], const Word16 localVAD, Word16 *voicing_sm, Word16 *voicing0_sm, Word16 *LF_EnergyRatio_sm,
                                     Word16 *predecision_flag, Word32 *diff_sm, Word32 *energy_sm, Word16 Q_new, Word16 EspecdB[])
{
    int rec = recording();
    if (rec) {
        begin("StableHighPitchDetect_fx");
        put16("pitch", pitch, 3); put16("voicing", voicing, 3); put16("wsp", wsp, 4 * L_SUBFR); put1("local_vad", localVAD);
        put1("voicing_sm", *voicing_sm); put1("voicing0_sm", *voicing0_sm); put1("lf_energy_ratio_sm", *LF_EnergyRatio_sm); put1("predecision_flag", *predecision_flag);
        put32("diff_sm", diff_sm, 1); put32("energy_sm", energy_sm, 1); put1("q_new", Q_new); put16("espec_db", EspecdB, 128);
    }
    __real_StableHighPitchDetect_fx(flag_spitch, pitch, voicing, wsp, localVAD, voicing_sm, voicing0_sm, LF_EnergyRatio_sm, predecision_flag, diff_sm, energy_sm, Q_new, EspecdB);
    if (rec) {
        arrow();
        put1("flag_spitch", *flag_spitch); put16("pitch", pitch, 3); put1("voicing_sm", *voicing_sm); put1("voicing0_sm", *voicing0_sm); put1("lf_energy_ratio_sm", *LF_EnergyRatio_sm);
        put1("predecision_flag", *predecision_flag); put32("diff_sm", diff_sm, 1); put32("energy_sm", energy_sm, 1);
        finish();
    }
}

void __real_pitch_ol2_fx(const Word16 pit_min, const Word16 pitch_ol, Word16 *pitch_fr_fx, Word16 *voicing_fr_fx, const Word16 pos, const Word16 *wsp_fx, const Word16 delta);
void __wrap_pitch_ol2_fx(const Word16 pit_min, const Word16 pitch_ol, Word16 *pitch_fr_fx, Word16 *voicing_fr_fx, const Word16 pos, const Word16 *wsp_fx, const Word16 delta)
{
    enum { BEFORE = 256 };
    int rec = recording();
    if (rec) {
        begin("pitch_ol2_fx");
        put1("pit_min", pit_min); put1("pitch_ol", pitch_ol); put1("pos", pos); put1("delta", delta);
        put16("wsp", wsp_fx - BEFORE, BEFORE + pos + L_SUBFR); put1("wsp_at", BEFORE);
    }
    __real_pitch_ol2_fx(pit_min, pitch_ol, pitch_fr_fx, voicing_fr_fx, pos, wsp_fx, delta);
    if (rec) { arrow(); put1("pitch_fr", *pitch_fr_fx); put1("voicing_fr", *voicing_fr_fx); finish(); }
}

/* ---- classification ---- */
void __real_find_tilt_fx(const Word32 fr_bands[], const Word32 bckr[], Word32 ee[2], const Word16 pitch[3], const Word16 voicing[3], const Word32 *lf_E, const Word16 corr_shift, const Word16 bwidth,
                         const Word16 max_band, Word32 hp_E[], const Word16 codec_mode, const Word16 Q_new, Word32 *bckr_tilt_lt, Word16 Opt_vbr_mode);
void __wrap_find_tilt_fx(const Word32 fr_bands[], const Word32 bckr[], Word32 ee[2], const Word16 pitch[3], const Word16 voicing[3], const Word32 *lf_E, const Word16 corr_shift, const Word16 bwidth,
                         const Word16 max_band, Word32 hp_E[], const Word16 codec_mode, const Word16 Q_new, Word32 *bckr_tilt_lt, Word16 Opt_vbr_mode)
{
    int rec = recording();
    if (rec) {
        begin("find_tilt_fx");
        put32("fr_bands", fr_bands, 2 * NB_BANDS); put32("bckr", bckr, NB_BANDS); put16("pitch", pitch, 3); put16("voicing", voicing, 3); put32("lf_e", lf_E, 2 * VOIC_BINS);
        put1("corr_shift", corr_shift); put1("bwidth", bwidth); put1("max_band", max_band); put1("codec_mode", codec_mode); put1("q_new", Q_new);
        put32("bckr_tilt_lt", bckr_tilt_lt, 1); put1("opt_vbr_mode", Opt_vbr_mode);
    }
    __real_find_tilt_fx(fr_bands, bckr, ee, pitch, voicing, lf_E, corr_shift, bwidth, max_band, hp_E, codec_mode, Q_new, bckr_tilt_lt, Opt_vbr_mode);
    if (rec) { arrow(); put32("ee", ee, 2); put32("hp_e", hp_E, 2); put32("bckr_tilt_lt", bckr_tilt_lt, 1); finish(); }
}

Word16 __real_find_uv_fx(Encoder_State_fx *st_fx, const Word16 *T_op_fr, const Word16 *voicing_fr, const Word16 *voicing, const Word16 *speech, const Word16 localVAD, const Word32 *ee, const Word16 corr_shift,
                         const Word16 relE, const Word16 Etot, const Word32 hp_E[], const Word16 Q_new, Word16 *flag_spitch, const Word16 voicing_sm, const Word16 shift, const Word16 last_core_orig);
Word16 __wrap_find_uv_fx(Encoder_State_fx *st_fx, const Word16 *T_op_fr, const Word16 *voicing_fr, const Word16 *voicing, const Word16 *speech, const Word16 localVAD, const Word32 *ee, const Word16 corr_shift,
                         const Word16 relE, const Word16 Etot, const Word32 hp_E[], const Word16 Q_new, Word16 *flag_spitch, const Word16 voicing_sm, const Word16 shift, const Word16 last_core_orig)
{
    enum { BEFORE = 32 };
    int rec = recording();
    if (rec) {
        begin("find_uv_fx");
        put16("t_op_fr", T_op_fr, 4); put16("voicing_fr", voicing_fr, 4); put16("voicing", voicing, 3); put16("speech", speech - BEFORE, BEFORE + 288); put1("speech_at", BEFORE);
        put1("local_vad", localVAD); put32("ee", ee, 2); put1("corr_shift", corr_shift); put1("rel_e", relE); put1("etot", Etot); put32("hp_e", hp_E, 2); put1("q_new", Q_new);
        put1("flag_spitch", *flag_spitch); put1("voicing_sm", voicing_sm); put1("shift", shift); put1("last_core_orig", last_core_orig);
        state_in(st_fx);
    }
    Word16 result = __real_find_uv_fx(st_fx, T_op_fr, voicing_fr, voicing, speech, localVAD, ee, corr_shift, relE, Etot, hp_E, Q_new, flag_spitch, voicing_sm, shift, last_core_orig);
    if (rec) { arrow(); put1("ret", result); put1("flag_spitch", *flag_spitch); state_out(st_fx); finish(); }
    return result;
}

Word16 __real_signal_clas_fx(Encoder_State_fx *st, Word16 *coder_type, const Word16 voicing[3], const Word16 *speech, const Word16 localVAD, const Word16 pit[3], const Word32 *ee, const Word16 relE,
                             const Word16 L_look, Word16 *uc_clas);
Word16 __wrap_signal_clas_fx(Encoder_State_fx *st, Word16 *coder_type, const Word16 voicing[3], const Word16 *speech, const Word16 localVAD, const Word16 pit[3], const Word32 *ee, const Word16 relE,
                             const Word16 L_look, Word16 *uc_clas)
{
    int rec = recording();
    if (rec) {
        begin("signal_clas_fx");
        put1("coder_type", *coder_type); put16("voicing", voicing, 3); put16("speech", speech, L_look + L_FRAME + 1); put1("local_vad", localVAD); put16("pit", pit, 3); put32("ee", ee, 2);
        put1("rel_e", relE); put1("l_look", L_look);
        state_in(st);
    }
    Word16 result = __real_signal_clas_fx(st, coder_type, voicing, speech, localVAD, pit, ee, relE, L_look, uc_clas);
    if (rec) { arrow(); put1("ret", result); put1("coder_type", *coder_type); put1("uc_clas", *uc_clas); state_out(st); finish(); }
    return result;
}

void __real_speech_music_classif_fx(Encoder_State_fx *st, Word16 *sp_aud_decision0, Word16 *sp_aud_decision1, Word16 *sp_aud_decision2, const Word16 *new_inp, const Word16 *inp, const Word16 vad_flag,
                                    const Word16 localVAD, const Word16 localVAD_HE_SAD, const Word16 pitch[3], const Word16 voicing[3], const Word16 lsp_new[M], const Word16 cor_map_sum,
                                    const Word32 epsP[M + 1], const Word32 PS[], const Word16 Etot, const Word16 old_cor, Word16 *coder_type, Word16 *attack_flag, Word16 non_sta, Word16 relE,
                                    Word16 Q_esp, Word16 Q_inp, Word16 *high_lpn_flag_ptr, Word16 flag_spitch);
void __wrap_speech_music_classif_fx(Encoder_State_fx *st, Word16 *sp_aud_decision0, Word16 *sp_aud_decision1, Word16 *sp_aud_decision2, const Word16 *new_inp, const Word16 *inp, const Word16 vad_flag,
                                    const Word16 localVAD, const Word16 localVAD_HE_SAD, const Word16 pitch[3], const Word16 voicing[3], const Word16 lsp_new[M], const Word16 cor_map_sum,
                                    const Word32 epsP[M + 1], const Word32 PS[], const Word16 Etot, const Word16 old_cor, Word16 *coder_type, Word16 *attack_flag, Word16 non_sta, Word16 relE,
                                    Word16 Q_esp, Word16 Q_inp, Word16 *high_lpn_flag_ptr, Word16 flag_spitch)
{
    int rec = recording();
    if (rec) {
        begin("speech_music_classif_fx");
        put16("new_inp", new_inp, L_FRAME); put16("inp", inp, L_FRAME); put1("vad_flag", vad_flag); put1("local_vad", localVAD); put1("local_vad_he_sad", localVAD_HE_SAD);
        put16("pitch", pitch, 3); put16("voicing", voicing, 3); put16("lsp_new", lsp_new, M); put1("cor_map_sum", cor_map_sum); put32("eps_p", epsP, M + 1); put32("ps", PS, 128);
        put1("etot", Etot); put1("old_cor", old_cor); put1("coder_type", *coder_type); put1("attack_flag", *attack_flag); put1("non_sta", non_sta); put1("rel_e", relE);
        put1("q_esp", Q_esp); put1("q_inp", Q_inp); put1("flag_spitch", flag_spitch);
        state_in(st);
    }
    __real_speech_music_classif_fx(st, sp_aud_decision0, sp_aud_decision1, sp_aud_decision2, new_inp, inp, vad_flag, localVAD, localVAD_HE_SAD, pitch, voicing, lsp_new, cor_map_sum, epsP, PS, Etot, old_cor,
                                   coder_type, attack_flag, non_sta, relE, Q_esp, Q_inp, high_lpn_flag_ptr, flag_spitch);
    if (rec) {
        arrow();
        put1("d0", *sp_aud_decision0); put1("d1", *sp_aud_decision1); put1("d2", *sp_aud_decision2); put1("coder_type", *coder_type); put1("attack_flag", *attack_flag);
        put1("high_lpn_flag", *high_lpn_flag_ptr);
        state_out(st);
        finish();
    }
}

void __real_wb_pre_proc_fx(Encoder_State_fx *st_fx, const Word16 *new_inp_resamp16k, Word16 *hb_speech);
void __wrap_wb_pre_proc_fx(Encoder_State_fx *st_fx, const Word16 *new_inp_resamp16k, Word16 *hb_speech)
{
    int rec = recording();
    if (rec) { begin("wb_pre_proc_fx"); put16("input", new_inp_resamp16k, L_FRAME16k); put16("hb_in", hb_speech, L_FRAME16k / 4); state_in(st_fx); }
    __real_wb_pre_proc_fx(st_fx, new_inp_resamp16k, hb_speech);
    if (rec) { arrow(); put16("hb_speech", hb_speech, L_FRAME16k / 4); state_out(st_fx); finish(); }
}

void __real_stat_noise_uv_enc_fx(Encoder_State_fx *st_fx, const Word16 coder_type, const Word32 *LepsP, Word16 *isp_new, Word16 *isp_mid, Word16 *Aq, Word16 *exc2, Word16 Q_new);
void __wrap_stat_noise_uv_enc_fx(Encoder_State_fx *st_fx, const Word16 coder_type, const Word32 *LepsP, Word16 *isp_new, Word16 *isp_mid, Word16 *Aq, Word16 *exc2, Word16 Q_new)
{
    int rec = recording();
    if (rec) {
        begin("stat_noise_uv_enc_fx");
        put1("coder_type", coder_type); put32("l_eps_p", LepsP, 2); put16("isp_new", isp_new, M); put16("isp_mid", isp_mid, M); put16("aq", Aq, 4 * (M + 1));
        put16("exc2", exc2, st_fx->L_frame_fx); put1("q_new", Q_new);
        state_in(st_fx);
    }
    __real_stat_noise_uv_enc_fx(st_fx, coder_type, LepsP, isp_new, isp_mid, Aq, exc2, Q_new);
    if (rec) { arrow(); put16("aq", Aq, 4 * (M + 1)); put16("exc2", exc2, st_fx->L_frame_fx); state_out(st_fx); finish(); }
}

void __real_update_average_rate_fx(Encoder_State_fx *st_fx);
void __wrap_update_average_rate_fx(Encoder_State_fx *st_fx)
{
    int rec = recording();
    if (rec) { begin("update_average_rate_fx"); state_in(st_fx); }
    __real_update_average_rate_fx(st_fx);
    if (rec) { arrow(); state_out(st_fx); finish(); }
}

void __real_core_coder_mode_switch(Encoder_State_fx *st, const Word16 bandwidth_in, const Word32 bitrate, const Word16 shift);
void __wrap_core_coder_mode_switch(Encoder_State_fx *st, const Word16 bandwidth_in, const Word32 bitrate, const Word16 shift)
{
    int rec = recording();
    if (rec) { begin("core_coder_mode_switch"); put1("bandwidth", bandwidth_in); put1("bitrate", bitrate); put1("shift", shift); state_in(st); }
    __real_core_coder_mode_switch(st, bandwidth_in, bitrate, shift);
    if (rec) { arrow(); state_out(st); finish(); }
}

int main(int argc, char **argv)
{
    if (argc < 6 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run TRACE_FILE MAX_FRAMES EVS_cod-arguments\n");
        return 2;
    }
    trace_fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    null_fd = open("/dev/null", O_WRONLY);
    trace_max_frames = atol(argv[3]);
    if (getenv("CLASSIF_FIRST")) trace_first = atol(getenv("CLASSIF_FIRST"));
    if (getenv("CLASSIF_STRIDE")) trace_stride = atol(getenv("CLASSIF_STRIDE"));
    if (trace_fd < 0) { fprintf(stderr, "cannot open the trace file\n"); return 2; }
    argv[3] = argv[0];
    fflush(stdout);
    dup2(null_fd, 1);
    reference_encoder_main(argc - 3, argv + 3);
    return 0;
}
