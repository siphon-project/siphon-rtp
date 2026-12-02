/* build-flags: -Wl,--wrap=coder_acelp -Wl,--wrap=bass_pf_enc -Wl,--wrap=E_ACELP_adaptive_codebook -Wl,--wrap=E_ACELP_innovative_codebook -Wl,--wrap=E_ACELP_xy2_corr -Wl,--wrap=encode_acelp_gains -Wl,--wrap=gauss_L2 -Wl,--wrap=Mode2_gp_clip -Wl,--wrap=Mode2_pit_encode -Wl,--wrap=E_GAIN_closed_loop_search */
/* Captures the calls the MODE2 encoder makes to its ACELP coder (coder_acelp) and to the functions
 * that coder and the bass post-filter estimate use, from a real run of the unchanged reference
 * encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`), so the Rust ports are
 * proven on inputs and states the encoder actually produces.
 *
 *   fn_enc_acelp_mode2_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is one of `coder_acelp`, `bass_pf_enc`, `adaptive`, `innovative`, `xy2`, `gains`,
 * `gauss`, `gp_clip`, `pit_encode`, `closed_loop` or `summary` (one short line per call of
 * coder_acelp). Every STRIDE-th call is recorded up to MAX_RECORDS records, one line each,
 * `inputs -> outputs` in the format of harness.h. coder_acelp records the whole encoder state
 * before (` in.`) and after (` st.`); the others every input and output buffer. A parameter
 * written through the reference's `Word16 **pt_indice` is recorded as the words written
 * (`prm`) and how many (`prm_count`). The encoder's own console output is discarded. */
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static const char *capture_function;
static long capture_stride = 1, capture_max = 0, capture_calls = 0, capture_records = 0;
static int capture_stdout = -1, capture_null = -1;

static void out_begin(void) { fflush(stdout); dup2(capture_stdout, 1); }
static void out_end(void) { fflush(stdout); dup2(capture_null, 1); }

static int wanted(const char *name)
{
    int record;
    if (strcmp(capture_function, name)) return 0;
    record = capture_calls % capture_stride == 0;
    capture_calls++;
    return record && capture_records < capture_max;
}

static void finished(void)
{
    if (++capture_records >= capture_max) { fflush(stdout); exit(0); }
}

#define BEFORE_START                                                                              \
    char *before_text = NULL;                                                                     \
    size_t before_length = 0;                                                                     \
    FILE *before_saved = stdout;                                                                  \
    FILE *before_memory = open_memstream(&before_text, &before_length);                           \
    fflush(stdout);                                                                               \
    stdout = before_memory;
#define BEFORE_END                                                                                \
    fflush(stdout);                                                                               \
    fclose(before_memory);                                                                        \
    stdout = before_saved;
#define EMIT_BEFORE                                                                               \
    out_begin();                                                                                  \
    fputs(before_text, stdout);                                                                   \
    free(before_text);

/* The excitation history in front of the frame (L_EXC_MEM) is part of every record that reads it. */
#define EXC_HISTORY L_EXC_MEM
#define SYN_HISTORY 320
/* bass_pf_enc reads the synthesis up to one pitch period past the frame (the encoder state's own
 * stale memory there): the record keeps that much. */
#define SYN_AHEAD 300
#define SENTINEL (-31337)

static void put_corr(const char *name, const ACELP_CbkCorr *g_corr)
{
    Word16 values[12];
    values[0] = g_corr->xx; values[1] = g_corr->y1y1; values[2] = g_corr->y2y2;
    values[3] = g_corr->xy1; values[4] = g_corr->xy2; values[5] = g_corr->y1y2;
    values[6] = g_corr->xx_e; values[7] = g_corr->y1y1_e; values[8] = g_corr->y2y2_e;
    values[9] = g_corr->xy1_e; values[10] = g_corr->xy2_e; values[11] = g_corr->y1y2_e;
    put16(name, values, 12);
}

static void put_bpf(const char *name, const struct MEM_BPF *mem)
{
    char field[64];
    snprintf(field, sizeof(field), "%s_noise_buf", name); put16(field, mem->noise_buf, 30);
    snprintf(field, sizeof(field), "%s_error_buf", name); put16(field, mem->error_buf, 15);
    snprintf(field, sizeof(field), "%s_lp_error", name); put1(field, mem->lp_error);
    snprintf(field, sizeof(field), "%s_lp_error_ener", name); put1(field, mem->lp_error_ener);
    snprintf(field, sizeof(field), "%s_noise_shift_old", name); put1(field, mem->noise_shift_old);
}

/* ------------------------------------------------------------------------------------------ */

Word16 __real_coder_acelp(ACELP_config *acelp_cfg, const Word16 coder_type, const Word16 A[], const Word16 Aq[], Word16 speech[], Word16 synth[], LPD_state *LPDmem, const Word16 voicing[], const Word16 T_op[], Word16 *prm, Word16 stab_fac, Encoder_State_fx *st, HANDLE_PLC_ENC_EVS hPlc_Ext, Word16 target_bits, Word16 Q_new, Word16 shift, Word16 *pitch_buf, Word16 *voice_factors, Word16 *bwe_exc);
Word16 __wrap_coder_acelp(ACELP_config *acelp_cfg, const Word16 coder_type, const Word16 A[], const Word16 Aq[], Word16 speech[], Word16 synth[], LPD_state *LPDmem, const Word16 voicing[], const Word16 T_op[], Word16 *prm, Word16 stab_fac, Encoder_State_fx *st, HANDLE_PLC_ENC_EVS hPlc_Ext, Word16 target_bits, Word16 Q_new, Word16 shift, Word16 *pitch_buf, Word16 *voice_factors, Word16 *bwe_exc)
{
    int record = wanted("coder_acelp");
    Word16 result;
    int i;
    if (!strcmp(capture_function, "summary")) {
        out_begin();
        printf("l_frame=%d coder_type=%d core_brate=%d total_brate=%d bwidth=%d igf=%d autocorr=%d sr_core=%d ltp_bits=%d ltp_mode=%d nrg_mode=%d gains_mode0=%d\n", (int)st->L_frame_fx, (int)coder_type, (int)st->core_brate_fx, (int)st->total_brate_fx, (int)st->bwidth_fx, (int)st->igf, (int)st->acelp_autocorr, (int)st->sr_core, (int)st->acelp_cfg.ltp_bits, (int)st->acelp_cfg.ltp_mode, (int)st->acelp_cfg.nrg_mode, (int)st->acelp_cfg.gains_mode[0]);
        out_end();
    }
    if (record) {
        for (i = 0; i < 2 * NPRM_DIV; i++) prm[i] = SENTINEL;
        BEFORE_START
        rd_record_cldfb(st);
        put1("cfg_is_state", acelp_cfg == &st->acelp_cfg);
        put1("mem_is_lpdmem", LPDmem == &st->LPDmem);
        put1("plc_is_state", hPlc_Ext == &st->plcExt);
        put1("speech_is_state", speech == st->speech_enc_pe);
        put1("synth_is_state", synth == st->synth);
        put1("coder_type", coder_type);
        put16("a", A, NB_SUBFR16k * (M + 1));
        put16("aq", Aq, NB_SUBFR16k * (M + 1));
        put16("voicing", voicing, 3);
        put16("t_op", T_op, 3);
        put1("stab_fac", stab_fac);
        put1("target_bits", target_bits);
        put1("q_new", Q_new);
        put1("shift", shift);
        put16("pitch_buf", pitch_buf, NB_SUBFR16k);
        put16("voice_factors", voice_factors, NB_SUBFR16k);
        put16("bwe_exc", bwe_exc - 2 * PIT16k_MAX, 2 * PIT16k_MAX + L_FRAME32k);
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    result = __real_coder_acelp(acelp_cfg, coder_type, A, Aq, speech, synth, LPDmem, voicing, T_op, prm, stab_fac, st, hPlc_Ext, target_bits, Q_new, shift, pitch_buf, voice_factors, bwe_exc);
    if (record) {
        arrow();
        put1("result", result);
        put16("prm", prm, 2 * NPRM_DIV);
        put16("pitch_buf", pitch_buf, NB_SUBFR16k);
        put16("voice_factors", voice_factors, NB_SUBFR16k);
        put16("bwe_exc", bwe_exc - 2 * PIT16k_MAX, 2 * PIT16k_MAX + L_FRAME32k);
        rd_record_cldfb(st);
        rd_dump_EncoderState(" st.", st);
        end_line();
        out_end();
        finished();
    }
    return result;
}

/* ------------------------------------------------------------------------------------------ */

Word16 __real_bass_pf_enc(Word16 *orig, Word16 *syn, Word16 *T_sf, Word16 *gainT_sf, Word16 l_frame, Word16 l_subfr, Word16 *gain_factor_param, Word16 mode, struct MEM_BPF *mem_bpf);
Word16 __wrap_bass_pf_enc(Word16 *orig, Word16 *syn, Word16 *T_sf, Word16 *gainT_sf, Word16 l_frame, Word16 l_subfr, Word16 *gain_factor_param, Word16 mode, struct MEM_BPF *mem_bpf)
{
    int record = wanted("bass_pf_enc");
    Word16 result;
    if (record) {
        BEFORE_START
        put16("orig", orig, l_frame);
        put16("syn", syn - SYN_HISTORY, SYN_HISTORY + l_frame + SYN_AHEAD);
        put16("t_sf", T_sf, NB_SUBFR16k);
        put16("gaint_sf", gainT_sf, NB_SUBFR16k);
        put1("l_frame", l_frame);
        put1("l_subfr", l_subfr);
        put1("mode", mode);
        put_bpf("in", mem_bpf);
        BEFORE_END
        EMIT_BEFORE
    }
    result = __real_bass_pf_enc(orig, syn, T_sf, gainT_sf, l_frame, l_subfr, gain_factor_param, mode, mem_bpf);
    if (record) {
        arrow();
        put1("result", result);
        put1("gain_factor_param", *gain_factor_param);
        put_bpf("out", mem_bpf);
        end_line();
        out_end();
        finished();
    }
    return result;
}

/* ------------------------------------------------------------------------------------------ */

void __real_E_ACELP_adaptive_codebook(Word16 *exc, Word16 T0, Word16 T0_frac, Word16 T0_res, Word16 T0_res_max, Word16 mode, Word16 i_subfr, Word16 L_subfr, Word16 L_frame, Word16 *h1, Word16 clip_gain, Word16 *xn, Word16 *y1, ACELP_CbkCorr *g_corr, Word16 **pt_indice, Word16 *pitch_gain, Word16 exp_xn, Word16 rf_mode, Word16 rf_coder_type, Word16 *lp_select);
void __wrap_E_ACELP_adaptive_codebook(Word16 *exc, Word16 T0, Word16 T0_frac, Word16 T0_res, Word16 T0_res_max, Word16 mode, Word16 i_subfr, Word16 L_subfr, Word16 L_frame, Word16 *h1, Word16 clip_gain, Word16 *xn, Word16 *y1, ACELP_CbkCorr *g_corr, Word16 **pt_indice, Word16 *pitch_gain, Word16 exp_xn, Word16 rf_mode, Word16 rf_coder_type, Word16 *lp_select)
{
    int record = wanted("adaptive");
    Word16 *first = *pt_indice;
    int length = EXC_HISTORY + i_subfr + L_subfr + 1;
    if (record) {
        BEFORE_START
        put16("exc", exc - EXC_HISTORY, length);
        put1("t0", T0); put1("t0_frac", T0_frac); put1("t0_res", T0_res); put1("t0_res_max", T0_res_max);
        put1("mode", mode); put1("i_subfr", i_subfr); put1("l_subfr", L_subfr); put1("l_frame", L_frame);
        put16("h1", h1, L_subfr);
        put1("clip_gain", clip_gain);
        put16("xn", xn, L_subfr);
        put16("y1", y1, L_subfr);
        put_corr("g_corr", g_corr);
        put1("pitch_gain", *pitch_gain);
        put1("exp_xn", exp_xn);
        put1("rf_mode", rf_mode);
        put1("rf_coder_type", rf_coder_type);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_E_ACELP_adaptive_codebook(exc, T0, T0_frac, T0_res, T0_res_max, mode, i_subfr, L_subfr, L_frame, h1, clip_gain, xn, y1, g_corr, pt_indice, pitch_gain, exp_xn, rf_mode, rf_coder_type, lp_select);
    if (record) {
        arrow();
        put16("exc", exc - EXC_HISTORY, length);
        put16("y1", y1, L_subfr);
        put_corr("g_corr", g_corr);
        put1("prm_count", *pt_indice - first);
        put16("prm", first, *pt_indice - first);
        put1("pitch_gain", *pitch_gain);
        put1("lp_select", *lp_select);
        end_line();
        out_end();
        finished();
    }
}

/* ------------------------------------------------------------------------------------------ */

void __real_E_ACELP_innovative_codebook(Word16 *exc, Word16 T0, Word16 T0_frac, Word16 T0_res, Word16 gain_pit, Word16 tilt_code, Word16 mode, Word16 formant_enh, Word16 formant_tilt, const Word16 formant_enh_num, const Word16 formant_enh_den, Word16 pitch_sharpening, Word16 pre_emphasis, Word16 phase_scrambling, Word16 i_subfr, const Word16 *Aq, Word16 *h1, Word16 *xn, Word16 *cn, Word16 *y1, Word16 *y2, Word8 acelpautoc, Word16 **pt_indice, Word16 *code, Word16 shift, const Word16 L_frame, const Word16 last_L_frame, const Word32 total_brate);
void __wrap_E_ACELP_innovative_codebook(Word16 *exc, Word16 T0, Word16 T0_frac, Word16 T0_res, Word16 gain_pit, Word16 tilt_code, Word16 mode, Word16 formant_enh, Word16 formant_tilt, const Word16 formant_enh_num, const Word16 formant_enh_den, Word16 pitch_sharpening, Word16 pre_emphasis, Word16 phase_scrambling, Word16 i_subfr, const Word16 *Aq, Word16 *h1, Word16 *xn, Word16 *cn, Word16 *y1, Word16 *y2, Word8 acelpautoc, Word16 **pt_indice, Word16 *code, Word16 shift, const Word16 L_frame, const Word16 last_L_frame, const Word32 total_brate)
{
    int record = wanted("innovative");
    Word16 *first = *pt_indice;
    if (record) {
        BEFORE_START
        put16("exc", exc, i_subfr + L_SUBFR);
        put1("t0", T0); put1("t0_frac", T0_frac); put1("t0_res", T0_res);
        put1("gain_pit", gain_pit); put1("tilt_code", tilt_code); put1("mode", mode);
        put1("formant_enh", formant_enh); put1("formant_tilt", formant_tilt);
        put1("formant_enh_num", formant_enh_num); put1("formant_enh_den", formant_enh_den);
        put1("pitch_sharpening", pitch_sharpening); put1("pre_emphasis", pre_emphasis);
        put1("phase_scrambling", phase_scrambling); put1("i_subfr", i_subfr);
        put16("aq", Aq, M + 1);
        put16("h1", h1, L_SUBFR);
        put16("xn", xn, L_SUBFR);
        put16("cn", cn, L_SUBFR);
        put16("y1", y1, L_SUBFR);
        put1("acelpautoc", acelpautoc);
        put1("shift", shift);
        put1("l_frame", L_frame); put1("last_l_frame", last_L_frame); put1("total_brate", total_brate);
        put1("carry", Carry);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_E_ACELP_innovative_codebook(exc, T0, T0_frac, T0_res, gain_pit, tilt_code, mode, formant_enh, formant_tilt, formant_enh_num, formant_enh_den, pitch_sharpening, pre_emphasis, phase_scrambling, i_subfr, Aq, h1, xn, cn, y1, y2, acelpautoc, pt_indice, code, shift, L_frame, last_L_frame, total_brate);
    if (record) {
        arrow();
        put16("y2", y2, L_SUBFR);
        put16("code", code, L_SUBFR);
        put1("prm_count", *pt_indice - first);
        put16("prm", first, *pt_indice - first);
        put1("carry", Carry);
        end_line();
        out_end();
        finished();
    }
}

/* ------------------------------------------------------------------------------------------ */

void __real_E_ACELP_xy2_corr(Word16 xn[], Word16 y1[], Word16 y2[], ACELP_CbkCorr *g_corr, Word16 L_subfr, Word16 exp_xn);
void __wrap_E_ACELP_xy2_corr(Word16 xn[], Word16 y1[], Word16 y2[], ACELP_CbkCorr *g_corr, Word16 L_subfr, Word16 exp_xn)
{
    int record = wanted("xy2");
    if (record) {
        BEFORE_START
        put16("xn", xn, L_subfr); put16("y1", y1, L_subfr); put16("y2", y2, L_subfr);
        put_corr("g_corr", g_corr);
        put1("l_subfr", L_subfr); put1("exp_xn", exp_xn);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_E_ACELP_xy2_corr(xn, y1, y2, g_corr, L_subfr, exp_xn);
    if (record) {
        arrow();
        put_corr("g_corr", g_corr);
        end_line();
        out_end();
        finished();
    }
}

/* ------------------------------------------------------------------------------------------ */

void __real_encode_acelp_gains(Word16 *code, Word16 gains_mode, Word16 mean_ener_code, Word16 clip_gain, ACELP_CbkCorr *g_corr, Word16 *gain_pit, Word32 *gain_code, Word16 **pt_indice, Word32 *past_gcode, Word16 *gain_inov, Word16 L_subfr, Word16 *code2, Word32 *gain_code2, Word8 noisy_speech_flag);
void __wrap_encode_acelp_gains(Word16 *code, Word16 gains_mode, Word16 mean_ener_code, Word16 clip_gain, ACELP_CbkCorr *g_corr, Word16 *gain_pit, Word32 *gain_code, Word16 **pt_indice, Word32 *past_gcode, Word16 *gain_inov, Word16 L_subfr, Word16 *code2, Word32 *gain_code2, Word8 noisy_speech_flag)
{
    int record = wanted("gains");
    Word16 *first = *pt_indice;
    if (record) {
        BEFORE_START
        put16("code", code, L_subfr);
        put1("gains_mode", gains_mode); put1("mean_ener_code", mean_ener_code); put1("clip_gain", clip_gain);
        put_corr("g_corr", g_corr);
        put1("gain_pit", *gain_pit);
        put1("gain_code2", *gain_code2);
        put16("code2", code2, L_subfr);
        put1("l_subfr", L_subfr);
        put1("noisy_speech_flag", noisy_speech_flag);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_encode_acelp_gains(code, gains_mode, mean_ener_code, clip_gain, g_corr, gain_pit, gain_code, pt_indice, past_gcode, gain_inov, L_subfr, code2, gain_code2, noisy_speech_flag);
    if (record) {
        arrow();
        put1("gain_pit", *gain_pit);
        put1("gain_code", *gain_code);
        put1("prm_count", *pt_indice - first);
        put16("prm", first, *pt_indice - first);
        put1("past_gcode", *past_gcode);
        put1("gain_inov", *gain_inov);
        put1("gain_code2", *gain_code2);
        end_line();
        out_end();
        finished();
    }
}

/* ------------------------------------------------------------------------------------------ */

void __real_gauss_L2(const Word16 h[], Word16 code[], const Word16 y2[], Word16 y11[], Word32 *gain, ACELP_CbkCorr *g_corr, const Word16 gain_pit, const Word16 tilt_code, const Word16 *Aq, const Word16 formant_enh_num, Word16 *seed_acelp, const Word16 shift);
void __wrap_gauss_L2(const Word16 h[], Word16 code[], const Word16 y2[], Word16 y11[], Word32 *gain, ACELP_CbkCorr *g_corr, const Word16 gain_pit, const Word16 tilt_code, const Word16 *Aq, const Word16 formant_enh_num, Word16 *seed_acelp, const Word16 shift)
{
    int record = wanted("gauss");
    if (record) {
        BEFORE_START
        put16("h", h, L_SUBFR); put16("y2", y2, L_SUBFR);
        put_corr("g_corr", g_corr);
        put1("gain_pit", gain_pit); put1("tilt_code", tilt_code);
        put16("aq", Aq, M + 1);
        put1("formant_enh_num", formant_enh_num);
        put1("seed", *seed_acelp);
        put1("shift", shift);
        put1("carry", Carry);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_gauss_L2(h, code, y2, y11, gain, g_corr, gain_pit, tilt_code, Aq, formant_enh_num, seed_acelp, shift);
    if (record) {
        arrow();
        put16("code", code, L_SUBFR); put16("y11", y11, L_SUBFR);
        put1("gain", *gain);
        put_corr("g_corr", g_corr);
        put1("seed", *seed_acelp);
        put1("carry", Carry);
        end_line();
        out_end();
        finished();
    }
}

/* ------------------------------------------------------------------------------------------ */

Word16 __real_Mode2_gp_clip(const Word16 *voicing, const Word16 i_subfr, const Word16 coder_type, const Word16 xn[], Word16 mem[], const Word16 L_subfr, const Word16 Q_xn);
Word16 __wrap_Mode2_gp_clip(const Word16 *voicing, const Word16 i_subfr, const Word16 coder_type, const Word16 xn[], Word16 mem[], const Word16 L_subfr, const Word16 Q_xn)
{
    int record = wanted("gp_clip");
    Word16 result;
    if (record) {
        BEFORE_START
        put16("voicing", voicing, 3); put1("i_subfr", i_subfr); put1("coder_type", coder_type);
        put16("xn", xn, L_subfr); put16("mem", mem, 6);
        put1("l_subfr", L_subfr); put1("q_xn", Q_xn);
        BEFORE_END
        EMIT_BEFORE
    }
    result = __real_Mode2_gp_clip(voicing, i_subfr, coder_type, xn, mem, L_subfr, Q_xn);
    if (record) {
        arrow();
        put1("result", result);
        put16("mem", mem, 6);
        end_line();
        out_end();
        finished();
    }
    return result;
}

/* ------------------------------------------------------------------------------------------ */

void __real_Mode2_pit_encode(const Word16 coder_type, const Word16 i_subfr, Word16 **pt_indice, Word16 *exc, const Word16 *T_op, Word16 *T0_min, Word16 *T0_min_frac, Word16 *T0_max, Word16 *T0_max_frac, Word16 *T0, Word16 *T0_frac, Word16 *T0_res, Word16 *h1, Word16 *xn, Word16 pit_min, Word16 pit_fr1, Word16 pit_fr1b, Word16 pit_fr2, Word16 pit_max, Word16 pit_res_max);
void __wrap_Mode2_pit_encode(const Word16 coder_type, const Word16 i_subfr, Word16 **pt_indice, Word16 *exc, const Word16 *T_op, Word16 *T0_min, Word16 *T0_min_frac, Word16 *T0_max, Word16 *T0_max_frac, Word16 *T0, Word16 *T0_frac, Word16 *T0_res, Word16 *h1, Word16 *xn, Word16 pit_min, Word16 pit_fr1, Word16 pit_fr1b, Word16 pit_fr2, Word16 pit_max, Word16 pit_res_max)
{
    int record = wanted("pit_encode");
    Word16 *first = *pt_indice;
    if (record) {
        BEFORE_START
        put1("coder_type", coder_type); put1("i_subfr", i_subfr);
        put16("exc", exc - EXC_HISTORY, EXC_HISTORY + L_SUBFR);
        put16("t_op", T_op, 3);
        put1("t0_min", *T0_min); put1("t0_min_frac", *T0_min_frac);
        put1("t0_max", *T0_max); put1("t0_max_frac", *T0_max_frac);
        put1("t0", *T0); put1("t0_frac", *T0_frac); put1("t0_res", *T0_res);
        put16("h1", h1, L_SUBFR); put16("xn", xn, L_SUBFR);
        put1("pit_min", pit_min); put1("pit_fr1", pit_fr1); put1("pit_fr1b", pit_fr1b);
        put1("pit_fr2", pit_fr2); put1("pit_max", pit_max); put1("pit_res_max", pit_res_max);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_Mode2_pit_encode(coder_type, i_subfr, pt_indice, exc, T_op, T0_min, T0_min_frac, T0_max, T0_max_frac, T0, T0_frac, T0_res, h1, xn, pit_min, pit_fr1, pit_fr1b, pit_fr2, pit_max, pit_res_max);
    if (record) {
        arrow();
        put1("t0_min", *T0_min); put1("t0_min_frac", *T0_min_frac);
        put1("t0_max", *T0_max); put1("t0_max_frac", *T0_max_frac);
        put1("t0", *T0); put1("t0_frac", *T0_frac); put1("t0_res", *T0_res);
        put1("prm_count", *pt_indice - first);
        put16("prm", first, *pt_indice - first);
        end_line();
        out_end();
        finished();
    }
}

/* ------------------------------------------------------------------------------------------ */

Word16 __real_E_GAIN_closed_loop_search(Word16 exc[], Word16 xn[], Word16 h[], Word16 t0_min, Word16 t0_min_frac, Word16 t0_max, Word16 t0_max_frac, Word16 t0_min_max_res, Word16 *pit_frac, Word16 *pit_res, Word16 pit_res_max, Word16 i_subfr, Word16 pit_min, Word16 pit_fr2, Word16 pit_fr1, Word16 L_subfr);
Word16 __wrap_E_GAIN_closed_loop_search(Word16 exc[], Word16 xn[], Word16 h[], Word16 t0_min, Word16 t0_min_frac, Word16 t0_max, Word16 t0_max_frac, Word16 t0_min_max_res, Word16 *pit_frac, Word16 *pit_res, Word16 pit_res_max, Word16 i_subfr, Word16 pit_min, Word16 pit_fr2, Word16 pit_fr1, Word16 L_subfr)
{
    int record = wanted("closed_loop");
    Word16 result;
    if (record) {
        BEFORE_START
        put16("exc", exc - EXC_HISTORY, EXC_HISTORY + L_subfr);
        put16("xn", xn, L_subfr); put16("h", h, L_subfr);
        put1("t0_min", t0_min); put1("t0_min_frac", t0_min_frac);
        put1("t0_max", t0_max); put1("t0_max_frac", t0_max_frac);
        put1("t0_min_max_res", t0_min_max_res); put1("pit_res_max", pit_res_max);
        put1("i_subfr", i_subfr); put1("pit_min", pit_min); put1("pit_fr2", pit_fr2); put1("pit_fr1", pit_fr1);
        put1("l_subfr", L_subfr);
        BEFORE_END
        EMIT_BEFORE
    }
    result = __real_E_GAIN_closed_loop_search(exc, xn, h, t0_min, t0_min_frac, t0_max, t0_max_frac, t0_min_max_res, pit_frac, pit_res, pit_res_max, i_subfr, pit_min, pit_fr2, pit_fr1, L_subfr);
    if (record) {
        arrow();
        put1("result", result); put1("pit_frac", *pit_frac); put1("pit_res", *pit_res);
        end_line();
        out_end();
        finished();
    }
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 7 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run FUNCTION STRIDE MAX_RECORDS EVS_cod-arguments\n");
        return 2;
    }
    capture_function = argv[2];
    capture_stride = atol(argv[3]);
    capture_max = atol(argv[4]);
    if (capture_stride < 1) capture_stride = 1;
    argv[4] = argv[0];
    fflush(stdout);
    capture_stdout = dup(1);
    capture_null = open("/dev/null", O_WRONLY);
    dup2(capture_null, 1);
    reference_encoder_main(argc - 4, argv + 4);
    return 0;
}
