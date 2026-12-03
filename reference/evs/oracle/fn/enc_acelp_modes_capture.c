/* build-flags: -Wl,--wrap=encod_gen_voic_fx -Wl,--wrap=encod_unvoiced_fx -Wl,--wrap=encod_tran_fx -Wl,--wrap=encod_audio_fx -Wl,--wrap=gain_enc_lbr_fx -Wl,--wrap=gain_enc_mless_fx -Wl,--wrap=gain_enc_tc_fx -Wl,--wrap=Es_pred_enc_fx -Wl,--wrap=gaus_encode_fx -Wl,--wrap=gsc_gainQ_fx -Wl,--wrap=FEC_encode_fx -Wl,--wrap=set_impulse_fx -Wl,--wrap=transition_enc_fx */
/* Captures the calls the encoder makes to the ACELP frame-mode coders (generic / voiced, unvoiced,
 * transition and audio frames), their gain quantisers, the Gaussian excitation coder, the GSC band
 * gain quantiser, the FEC side information and the glottal impulse search, from a real run of the
 * unchanged reference encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`), so the
 * Rust ports are proven on inputs and states the encoder actually produces.
 *
 *   fn_enc_acelp_modes_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is one of gen_voic, unvoiced, tran, audio (whole encoder state before ` in.` and after
 * ` st.`), gain_lbr, gain_mless, gain_tc, es_pred, gaus, gsc_gain, fec, impulse (their inputs and
 * outputs, the list of indices before ` in_` and after). Every STRIDE-th call is recorded up to
 * MAX_RECORDS records, one line each, `inputs -> outputs` in the format of harness.h. The
 * encoder's own console output is discarded. */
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

#define EXC_HIST L_EXC_MEM
#define BWE_HIST (PIT16k_MAX * 2)
#define BWE_LEN 640

/* The occupied slots of the list of indices and the counters, under the given prefix. */
static void put_indices(const char *prefix, const Encoder_State_fx *st)
{
    char name[32];
    printf(" %sslot=", prefix);
    for (int i = 0, n = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) printf(n++ ? ",%d" : "%d", i);
    printf(" %svalue=", prefix);
    for (int i = 0, n = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) printf(n++ ? ",%u" : "%u", (unsigned)st->ind_list_fx[i].value);
    printf(" %sbits=", prefix);
    for (int i = 0, n = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) printf(n++ ? ",%d" : "%d", st->ind_list_fx[i].nb_bits);
    snprintf(name, sizeof(name), "%snext", prefix);
    put1(name, st->next_ind_fx);
    snprintf(name, sizeof(name), "%slast", prefix);
    put1(name, st->last_ind_fx);
    snprintf(name, sizeof(name), "%stotal", prefix);
    put1(name, st->nb_bits_tot_fx);
}

/* ---- the whole-state frame-mode coders ---- */

/* the inputs every frame-mode coder shares, from `speech` (with M samples of history) on */
static void put_frame_inputs(const Encoder_State_fx *st, const LPD_state *mem, const Word16 *speech, const Word16 *Aw,
                             const Word16 *Aq, const Word16 *T_op, const Word16 *voicing, const Word16 *res,
                             const Word16 *exc, const Word16 *bwe_exc, Word16 shift, Word16 Q_new)
{
    int l_frame = st->L_frame_fx, subframes = l_frame / L_SUBFR;
    put1("l_frame", l_frame);
    put1("mem_is_lpdmem", mem == &st->LPDmem);
    put16("speech", speech - M, M + l_frame);
    put16("aw", Aw, subframes * (M + 1));
    put16("aq", Aq, subframes * (M + 1));
    put16("t_op", T_op, 3);
    put16("voicing", voicing, 3);
    put16("res", res, l_frame);
    put16("exc", exc - EXC_HIST, EXC_HIST + l_frame + 1);
    put16("bwe_exc", bwe_exc - BWE_HIST, BWE_HIST + BWE_LEN);
    put1("shift", shift);
    put1("q_new", Q_new);
}

static void put_frame_outputs(const Encoder_State_fx *st, const Word16 *syn, const Word16 *exc, const Word16 *bwe_exc,
                              const Word16 *pitch_buf, const Word16 *voice_factors)
{
    int l_frame = st->L_frame_fx, subframes = l_frame / L_SUBFR;
    put16("syn", syn, l_frame);
    put16("exc", exc - EXC_HIST, EXC_HIST + l_frame + 1);
    put16("bwe_exc", bwe_exc - BWE_HIST, BWE_HIST + BWE_LEN);
    put16("pitch_buf", pitch_buf, subframes);
    put16("voice_factors", voice_factors, subframes);
}

void __real_encod_gen_voic_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 L_frame_fx, const Word16 sharpFlag_fx, const Word16 speech_fx[], const Word16 Aw_fx[], const Word16 Aq_fx[], const Word16 coder_type_fx, const Word16 Es_pred_fx, const Word16 T_op_fx[], const Word16 voicing_fx[], const Word16 *res_fx, Word16 *syn_fx, Word16 *exc_fx, Word16 *exc2_fx, Word16 *pitch_buf_fx, Word16 *voice_factors_fx, Word16 *bwe_exc_fx, Word16 *unbits_fx, Word16 shift, Word16 Q_new);
void __wrap_encod_gen_voic_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 L_frame_fx, const Word16 sharpFlag_fx, const Word16 speech_fx[], const Word16 Aw_fx[], const Word16 Aq_fx[], const Word16 coder_type_fx, const Word16 Es_pred_fx, const Word16 T_op_fx[], const Word16 voicing_fx[], const Word16 *res_fx, Word16 *syn_fx, Word16 *exc_fx, Word16 *exc2_fx, Word16 *pitch_buf_fx, Word16 *voice_factors_fx, Word16 *bwe_exc_fx, Word16 *unbits_fx, Word16 shift, Word16 Q_new)
{
    int record = wanted("gen_voic");
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put_frame_inputs(st_fx, mem, speech_fx, Aw_fx, Aq_fx, T_op_fx, voicing_fx, res_fx, exc_fx, bwe_exc_fx, shift, Q_new);
        put1("sharp", sharpFlag_fx);
        put1("coder_type", coder_type_fx);
        put1("es_pred", Es_pred_fx);
        put1("unbits", *unbits_fx);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    /* the reference leaves part of exc2 unwritten; start from zeros so the record is deterministic */
    memset(exc2_fx, 0, sizeof(Word16) * L_frame_fx);
    __real_encod_gen_voic_fx(st_fx, mem, L_frame_fx, sharpFlag_fx, speech_fx, Aw_fx, Aq_fx, coder_type_fx, Es_pred_fx, T_op_fx, voicing_fx, res_fx, syn_fx, exc_fx, exc2_fx, pitch_buf_fx, voice_factors_fx, bwe_exc_fx, unbits_fx, shift, Q_new);
    if (record) {
        arrow();
        put_frame_outputs(st_fx, syn_fx, exc_fx, bwe_exc_fx, pitch_buf_fx, voice_factors_fx);
        put16("exc2", exc2_fx, st_fx->L_frame_fx);
        put1("unbits", *unbits_fx);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_encod_unvoiced_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 *speech_fx, const Word16 Aw_fx[], const Word16 *Aq_fx, const Word16 vad_flag_fx, const Word16 *res_fx, Word16 *syn_fx, Word16 *tmp_noise_fx, Word16 *exc_fx, Word16 *pitch_buf_fx, Word16 *voice_factors_fx, Word16 *bwe_exc_fx, const Word16 Q_new, const Word16 shift);
void __wrap_encod_unvoiced_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 *speech_fx, const Word16 Aw_fx[], const Word16 *Aq_fx, const Word16 vad_flag_fx, const Word16 *res_fx, Word16 *syn_fx, Word16 *tmp_noise_fx, Word16 *exc_fx, Word16 *pitch_buf_fx, Word16 *voice_factors_fx, Word16 *bwe_exc_fx, const Word16 Q_new, const Word16 shift)
{
    int record = wanted("unvoiced");
    Word16 zeros[3] = {0, 0, 0};
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put_frame_inputs(st_fx, mem, speech_fx, Aw_fx, Aq_fx, zeros, zeros, res_fx, exc_fx, bwe_exc_fx, shift, Q_new);
        put1("vad_flag", vad_flag_fx);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_encod_unvoiced_fx(st_fx, mem, speech_fx, Aw_fx, Aq_fx, vad_flag_fx, res_fx, syn_fx, tmp_noise_fx, exc_fx, pitch_buf_fx, voice_factors_fx, bwe_exc_fx, Q_new, shift);
    if (record) {
        arrow();
        put_frame_outputs(st_fx, syn_fx, exc_fx, bwe_exc_fx, pitch_buf_fx, voice_factors_fx);
        put1("tmp_noise", *tmp_noise_fx);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

Word16 __real_encod_tran_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 L_frame_fx, const Word16 speech_fx[], const Word16 Aw_fx[], const Word16 Aq_fx[], const Word16 coder_type, const Word16 Es_pred_fx, const Word16 T_op_fx[], const Word16 voicing_fx[], const Word16 *res_fx, Word16 *syn_fx, Word16 *exc_fx, Word16 *exc2_fx, Word16 *pitch_buf_fx, Word16 *voice_factors, Word16 *bwe_exc_fx, const Word16 gsc_attack_flag, Word16 *unbits, Word16 sharpFlag, const Word16 shift, const Word16 Q_new);
Word16 __wrap_encod_tran_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 L_frame_fx, const Word16 speech_fx[], const Word16 Aw_fx[], const Word16 Aq_fx[], const Word16 coder_type, const Word16 Es_pred_fx, const Word16 T_op_fx[], const Word16 voicing_fx[], const Word16 *res_fx, Word16 *syn_fx, Word16 *exc_fx, Word16 *exc2_fx, Word16 *pitch_buf_fx, Word16 *voice_factors, Word16 *bwe_exc_fx, const Word16 gsc_attack_flag, Word16 *unbits, Word16 sharpFlag, const Word16 shift, const Word16 Q_new)
{
    int record = wanted("tran");
    Word16 ret;
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put_frame_inputs(st_fx, mem, speech_fx, Aw_fx, Aq_fx, T_op_fx, voicing_fx, res_fx, exc_fx, bwe_exc_fx, shift, Q_new);
        put1("sharp", sharpFlag);
        put1("coder_type", coder_type);
        put1("es_pred", Es_pred_fx);
        put1("attack", gsc_attack_flag);
        put1("unbits", *unbits);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    memset(exc2_fx, 0, sizeof(Word16) * L_frame_fx);
    ret = __real_encod_tran_fx(st_fx, mem, L_frame_fx, speech_fx, Aw_fx, Aq_fx, coder_type, Es_pred_fx, T_op_fx, voicing_fx, res_fx, syn_fx, exc_fx, exc2_fx, pitch_buf_fx, voice_factors, bwe_exc_fx, gsc_attack_flag, unbits, sharpFlag, shift, Q_new);
    if (record) {
        arrow();
        put_frame_outputs(st_fx, syn_fx, exc_fx, bwe_exc_fx, pitch_buf_fx, voice_factors);
        put16("exc2", exc2_fx, st_fx->L_frame_fx);
        put1("unbits", *unbits);
        put1("ret", ret);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
    return ret;
}

void __real_encod_audio_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 speech[], const Word16 Aw_fx[], const Word16 Aq_fx[], const Word16 T_op[], const Word16 voicing[], const Word16 *res, Word16 *synth, Word16 *exc, Word16 *pitch_buf, Word16 *voice_factors, Word16 *bwe_exc, const Word16 gsc_attack_flag, const Word16 coder_type, Word16 *lsf_new, Word16 *tmp_noise, Word16 Q_new, Word16 shift);
void __wrap_encod_audio_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 speech[], const Word16 Aw_fx[], const Word16 Aq_fx[], const Word16 T_op[], const Word16 voicing[], const Word16 *res, Word16 *synth, Word16 *exc, Word16 *pitch_buf, Word16 *voice_factors, Word16 *bwe_exc, const Word16 gsc_attack_flag, const Word16 coder_type, Word16 *lsf_new, Word16 *tmp_noise, Word16 Q_new, Word16 shift)
{
    int record = wanted("audio");
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put_frame_inputs(st_fx, mem, speech, Aw_fx, Aq_fx, T_op, voicing, res, exc, bwe_exc, shift, Q_new);
        put1("coder_type", coder_type);
        put1("attack", gsc_attack_flag);
        put16("lsf_new", lsf_new, M);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_encod_audio_fx(st_fx, mem, speech, Aw_fx, Aq_fx, T_op, voicing, res, synth, exc, pitch_buf, voice_factors, bwe_exc, gsc_attack_flag, coder_type, lsf_new, tmp_noise, Q_new, shift);
    if (record) {
        arrow();
        put_frame_outputs(st_fx, synth, exc, bwe_exc, pitch_buf, voice_factors);
        put1("tmp_noise", *tmp_noise);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

/* ---- the quantisers and small coders: inputs and outputs, and the list of indices ---- */

void __real_gain_enc_lbr_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 coder_type, const Word16 i_subfr, const Word16 *xn, const Word16 *y1, const Word16 Q_xn, const Word16 *y2, const Word16 *code, Word16 *gain_pit, Word32 *gain_code, Word16 *gain_inov, Word32 *norm_gain_code, Word16 *g_corr, Word32 gc_mem[], Word16 gp_mem[], const Word16 clip_gain);
void __wrap_gain_enc_lbr_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 coder_type, const Word16 i_subfr, const Word16 *xn, const Word16 *y1, const Word16 Q_xn, const Word16 *y2, const Word16 *code, Word16 *gain_pit, Word32 *gain_code, Word16 *gain_inov, Word32 *norm_gain_code, Word16 *g_corr, Word32 gc_mem[], Word16 gp_mem[], const Word16 clip_gain)
{
    int record = wanted("gain_lbr");
    if (!strcmp(capture_function, "gain_lbr_clip")) {
        /* the same call with the pitch gain clipping flag raised (the conformance inputs seldom raise it),
         * on the state as it was (restored afterwards) */
        Indice_fx saved_list[MAX_NUM_INDICES];
        Word16 saved_next = st_fx->next_ind_fx, saved_last = st_fx->last_ind_fx, saved_total = st_fx->nb_bits_tot_fx;
        Word32 gc_in[3], gc_out[3];
        Word16 gp_in[3], gp_out[3], g_corr_in[4], g_corr_out[10];
        Word16 pit = 0, inov = 0;
        Word32 code_gain = 0, norm = 0;
        if (wanted("gain_lbr_clip")) {
            memcpy(saved_list, st_fx->ind_list_fx, sizeof(saved_list));
            memcpy(gc_in, gc_mem, sizeof(gc_in)); memcpy(gp_in, gp_mem, sizeof(gp_in));
            memcpy(gc_out, gc_mem, sizeof(gc_out)); memcpy(gp_out, gp_mem, sizeof(gp_out));
            memcpy(g_corr_in, g_corr, sizeof(g_corr_in)); memcpy(g_corr_out, g_corr, sizeof(g_corr_out));
            BEFORE_START
            put1("brate", core_brate); put1("coder_type", coder_type); put1("i_subfr", i_subfr);
            put16("xn", xn, L_SUBFR); put16("y1", y1, L_SUBFR); put1("q_xn", Q_xn); put16("y2", y2, L_SUBFR);
            put16("code", code, L_SUBFR); put16("g_corr", g_corr_in, 4); put32("gc_mem", gc_in, 3); put16("gp_mem", gp_in, 3);
            put1("clip", 1);
            put_indices("in_", st_fx);
            BEFORE_END
            EMIT_BEFORE
            __real_gain_enc_lbr_fx(st_fx, core_brate, coder_type, i_subfr, xn, y1, Q_xn, y2, code, &pit, &code_gain, &inov, &norm, g_corr_out, gc_out, gp_out, 1);
            arrow();
            put1("gain_pit", pit); put1("gain_code", code_gain); put1("gain_inov", inov);
            put1("norm_gain_code", norm); put32("gc_mem", gc_out, 3); put16("gp_mem", gp_out, 3);
            put_indices("", st_fx);
            end_line();
            out_end();
            memcpy(st_fx->ind_list_fx, saved_list, sizeof(saved_list));
            st_fx->next_ind_fx = saved_next; st_fx->last_ind_fx = saved_last; st_fx->nb_bits_tot_fx = saved_total;
            finished();
        }
    }
    if (record) {
        BEFORE_START
        put1("brate", core_brate); put1("coder_type", coder_type); put1("i_subfr", i_subfr);
        put16("xn", xn, L_SUBFR); put16("y1", y1, L_SUBFR); put1("q_xn", Q_xn); put16("y2", y2, L_SUBFR);
        put16("code", code, L_SUBFR); put16("g_corr", g_corr, 4); put32("gc_mem", gc_mem, 3); put16("gp_mem", gp_mem, 3);
        put1("clip", clip_gain);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_gain_enc_lbr_fx(st_fx, core_brate, coder_type, i_subfr, xn, y1, Q_xn, y2, code, gain_pit, gain_code, gain_inov, norm_gain_code, g_corr, gc_mem, gp_mem, clip_gain);
    if (record) {
        arrow();
        put1("gain_pit", *gain_pit); put1("gain_code", *gain_code); put1("gain_inov", *gain_inov);
        put1("norm_gain_code", *norm_gain_code); put32("gc_mem", gc_mem, 3); put16("gp_mem", gp_mem, 3);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_gain_enc_mless_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 L_frame, const Word16 coder_type, const Word16 i_subfr, const Word16 tc_subfr, const Word16 *xn, const Word16 *y1, const Word16 Q_xn, const Word16 *y2, const Word16 *code, const Word16 Es_pred, Word16 *gain_pit, Word32 *gain_code, Word16 *gain_inov, Word32 *norm_gain_code, Word16 *g_corr, const Word16 clip_gain);
void __wrap_gain_enc_mless_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 L_frame, const Word16 coder_type, const Word16 i_subfr, const Word16 tc_subfr, const Word16 *xn, const Word16 *y1, const Word16 Q_xn, const Word16 *y2, const Word16 *code, const Word16 Es_pred, Word16 *gain_pit, Word32 *gain_code, Word16 *gain_inov, Word32 *norm_gain_code, Word16 *g_corr, const Word16 clip_gain)
{
    int record = wanted("gain_mless");
    if (!strcmp(capture_function, "gain_mless_clip")) {
        /* the same call with each pitch gain clipping flag (the conformance inputs seldom raise it), on the
         * state as it was (restored afterwards) */
        for (Word16 variant = 1; variant <= 2; variant++) {
            Indice_fx saved_list[MAX_NUM_INDICES];
            Word16 saved_next = st_fx->next_ind_fx, saved_last = st_fx->last_ind_fx, saved_total = st_fx->nb_bits_tot_fx;
            Word16 pit = 0, inov = 0, g_corr_copy[10];
            Word32 code_gain = 0, norm = 0;
            if (!wanted("gain_mless_clip")) continue;
            memcpy(saved_list, st_fx->ind_list_fx, sizeof(saved_list));
            memcpy(g_corr_copy, g_corr, sizeof(g_corr_copy));
            BEFORE_START
            put1("brate", core_brate); put1("l_frame", L_frame); put1("coder_type", coder_type); put1("i_subfr", i_subfr);
            put1("tc_subfr", tc_subfr); put16("xn", xn, L_SUBFR); put16("y1", y1, L_SUBFR); put1("q_xn", Q_xn);
            put16("y2", y2, L_SUBFR); put16("code", code, L_SUBFR); put1("es_pred", Es_pred); put16("g_corr", g_corr_copy, 4);
            put1("clip", variant);
            put_indices("in_", st_fx);
            BEFORE_END
            EMIT_BEFORE
            __real_gain_enc_mless_fx(st_fx, core_brate, L_frame, coder_type, i_subfr, tc_subfr, xn, y1, Q_xn, y2, code, Es_pred, &pit, &code_gain, &inov, &norm, g_corr_copy, variant);
            arrow();
            put1("gain_pit", pit); put1("gain_code", code_gain); put1("gain_inov", inov);
            put1("norm_gain_code", norm);
            put_indices("", st_fx);
            end_line();
            out_end();
            memcpy(st_fx->ind_list_fx, saved_list, sizeof(saved_list));
            st_fx->next_ind_fx = saved_next; st_fx->last_ind_fx = saved_last; st_fx->nb_bits_tot_fx = saved_total;
            finished();
        }
    }
    if (record) {
        BEFORE_START
        put1("brate", core_brate); put1("l_frame", L_frame); put1("coder_type", coder_type); put1("i_subfr", i_subfr);
        put1("tc_subfr", tc_subfr); put16("xn", xn, L_SUBFR); put16("y1", y1, L_SUBFR); put1("q_xn", Q_xn);
        put16("y2", y2, L_SUBFR); put16("code", code, L_SUBFR); put1("es_pred", Es_pred); put16("g_corr", g_corr, 4);
        put1("clip", clip_gain);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_gain_enc_mless_fx(st_fx, core_brate, L_frame, coder_type, i_subfr, tc_subfr, xn, y1, Q_xn, y2, code, Es_pred, gain_pit, gain_code, gain_inov, norm_gain_code, g_corr, clip_gain);
    if (record) {
        arrow();
        put1("gain_pit", *gain_pit); put1("gain_code", *gain_code); put1("gain_inov", *gain_inov);
        put1("norm_gain_code", *norm_gain_code);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_gain_enc_tc_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 L_frame, const Word16 i_subfr, const Word16 tc_subfr, const Word16 xn_fx[], const Word16 y2_fx[], const Word16 code_fx[], const Word16 Es_pred_fx, Word16 *gain_pit_fx, Word32 *gain_code_fx, Word16 *gain_inov_fx, Word32 *norm_gain_code_fx, const Word16 Q_xn);
void __wrap_gain_enc_tc_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 L_frame, const Word16 i_subfr, const Word16 tc_subfr, const Word16 xn_fx[], const Word16 y2_fx[], const Word16 code_fx[], const Word16 Es_pred_fx, Word16 *gain_pit_fx, Word32 *gain_code_fx, Word16 *gain_inov_fx, Word32 *norm_gain_code_fx, const Word16 Q_xn)
{
    int record = wanted("gain_tc");
    if (!strcmp(capture_function, "gain_tc_rates")) {
        /* the same call at other rates and TC subframes whose gain codebook has 2 or 3 bits (the
         * conformance inputs reach only the logarithmic quantiser), on the state as it was */
        static const Word32 rates[] = {7200, 8000, 9600, 11600, 13200, 16400, 24400, 32000};
        static const Word16 tcs[] = {-1, 0, 1, 2, 3, 4, 64, 128, 192};
        for (size_t r = 0; r < sizeof(rates) / sizeof(rates[0]); r++) {
            for (size_t t = 0; t < sizeof(tcs) / sizeof(tcs[0]); t++) {
                Word16 bits = gain_bits_tbl[BIT_ALLOC_IDX_fx(rates[r], TRANSITION, i_subfr, TC_SUBFR2IDX_fx(tcs[t]))];
                Indice_fx saved_list[MAX_NUM_INDICES];
                Word16 saved_next = st_fx->next_ind_fx, saved_last = st_fx->last_ind_fx, saved_total = st_fx->nb_bits_tot_fx;
                Word16 pit = 0, inov = 0;
                Word32 code_gain = 0, norm = 0;
                if ((bits != 2 && bits != 3) || L_frame != L_FRAME || !wanted("gain_tc_rates")) continue;
                memcpy(saved_list, st_fx->ind_list_fx, sizeof(saved_list));
                BEFORE_START
                put1("brate", rates[r]); put1("l_frame", L_frame); put1("i_subfr", i_subfr); put1("tc_subfr", tcs[t]);
                put16("xn", xn_fx, L_SUBFR); put16("y2", y2_fx, L_SUBFR); put16("code", code_fx, L_SUBFR);
                put1("es_pred", Es_pred_fx); put1("q_xn", Q_xn);
                put_indices("in_", st_fx);
                BEFORE_END
                EMIT_BEFORE
                __real_gain_enc_tc_fx(st_fx, rates[r], L_frame, i_subfr, tcs[t], xn_fx, y2_fx, code_fx, Es_pred_fx, &pit, &code_gain, &inov, &norm, Q_xn);
                arrow();
                put1("gain_pit", pit); put1("gain_code", code_gain); put1("gain_inov", inov);
                put1("norm_gain_code", norm);
                put_indices("", st_fx);
                end_line();
                out_end();
                memcpy(st_fx->ind_list_fx, saved_list, sizeof(saved_list));
                st_fx->next_ind_fx = saved_next; st_fx->last_ind_fx = saved_last; st_fx->nb_bits_tot_fx = saved_total;
                finished();
            }
        }
    }
    if (record) {
        BEFORE_START
        put1("brate", core_brate); put1("l_frame", L_frame); put1("i_subfr", i_subfr); put1("tc_subfr", tc_subfr);
        put16("xn", xn_fx, L_SUBFR); put16("y2", y2_fx, L_SUBFR); put16("code", code_fx, L_SUBFR);
        put1("es_pred", Es_pred_fx); put1("q_xn", Q_xn);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_gain_enc_tc_fx(st_fx, core_brate, L_frame, i_subfr, tc_subfr, xn_fx, y2_fx, code_fx, Es_pred_fx, gain_pit_fx, gain_code_fx, gain_inov_fx, norm_gain_code_fx, Q_xn);
    if (record) {
        arrow();
        put1("gain_pit", *gain_pit_fx); put1("gain_code", *gain_code_fx); put1("gain_inov", *gain_inov_fx);
        put1("norm_gain_code", *norm_gain_code_fx);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_Es_pred_enc_fx(Word16 *Es_pred, Word16 *indice, const Word16 L_frame, const Word16 *res, const Word16 *voicing, const Word16 nb_bits, const Word16 no_ltp, Word16 Q_new);
void __wrap_Es_pred_enc_fx(Word16 *Es_pred, Word16 *indice, const Word16 L_frame, const Word16 *res, const Word16 *voicing, const Word16 nb_bits, const Word16 no_ltp, Word16 Q_new)
{
    int record = wanted("es_pred");
    if (record) {
        out_begin();
        put1("l_frame", L_frame); put16("res", res, L_frame); put16("voicing", voicing, 3); put1("nb_bits", nb_bits);
        put1("no_ltp", no_ltp); put1("q_new", Q_new);
    }
    __real_Es_pred_enc_fx(Es_pred, indice, L_frame, res, voicing, nb_bits, no_ltp, Q_new);
    if (record) {
        arrow();
        put1("es_pred", *Es_pred); put1("indice", *indice);
        end_line();
        out_end();
        finished();
    }
}

Word16 __real_gaus_encode_fx(Encoder_State_fx *st_fx, const Word16 i_subfr, const Word16 *h1, const Word16 *xn, Word16 *exc, Word16 *mem_w0, Word16 *clip_gain, Word16 *tilt_code, Word16 *code, Word32 *gain_code, Word16 *y2, Word16 *gain_inov, Word16 *voice_fac, Word16 *gain_pit, const Word16 Q_new, const Word16 shift, Word32 *norm_gain_code, const Word32 core_brate);
Word16 __wrap_gaus_encode_fx(Encoder_State_fx *st_fx, const Word16 i_subfr, const Word16 *h1, const Word16 *xn, Word16 *exc, Word16 *mem_w0, Word16 *clip_gain, Word16 *tilt_code, Word16 *code, Word32 *gain_code, Word16 *y2, Word16 *gain_inov, Word16 *voice_fac, Word16 *gain_pit, const Word16 Q_new, const Word16 shift, Word32 *norm_gain_code, const Word32 core_brate)
{
    int record = wanted("gaus");
    Word16 ret;
    if (record) {
        BEFORE_START
        put1("i_subfr", i_subfr); put16("h1", h1, L_SUBFR); put16("xn", xn, L_SUBFR); put1("q_new", Q_new);
        put1("shift", shift); put1("brate", core_brate);
        put1("args_are_state", mem_w0 == &st_fx->LPDmem.mem_w0 && clip_gain == st_fx->clip_var_fx && tilt_code == &st_fx->LPDmem.tilt_code);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    ret = __real_gaus_encode_fx(st_fx, i_subfr, h1, xn, exc, mem_w0, clip_gain, tilt_code, code, gain_code, y2, gain_inov, voice_fac, gain_pit, Q_new, shift, norm_gain_code, core_brate);
    if (record) {
        arrow();
        put16("exc", exc + i_subfr, L_SUBFR); put1("mem_w0", *mem_w0); put16("clip_var", clip_gain, 6); put1("tilt_code", *tilt_code);
        put16("code", code, L_SUBFR); put1("gain_code", *gain_code); put16("y2", y2, L_SUBFR); put1("gain_inov", *gain_inov);
        put1("voice_fac", *voice_fac); put1("gain_pit", *gain_pit); put1("norm_gain_code", *norm_gain_code); put1("ret", ret);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
    return ret;
}

Word16 __real_gsc_gainQ_fx(Encoder_State_fx *st_fx, const Word16 y_gain4[], Word16 y_gainQ[], const Word32 core_brate, const Word16 coder_type, const Word16 bwidth);
Word16 __wrap_gsc_gainQ_fx(Encoder_State_fx *st_fx, const Word16 y_gain4[], Word16 y_gainQ[], const Word32 core_brate, const Word16 coder_type, const Word16 bwidth)
{
    int record = wanted("gsc_gain");
    Word16 ret;
    if (!strcmp(capture_function, "gsc_gain_variants")) {
        /* the same call at other rates, bandwidths and coder types and with perturbed band gains (the
         * conformance inputs never let the clamps around the mean gain act), on the state as it was */
        static const Word32 rates[] = {7200, 8000, 9600, 13200};
        static const Word16 coders[] = {INACTIVE, AUDIO}, bwidths[] = {NB, WB};
        for (int variant = 0; variant < 6; variant++) {
            Indice_fx saved_list[MAX_NUM_INDICES];
            Word16 saved_next = st_fx->next_ind_fx, saved_last = st_fx->last_ind_fx, saved_total = st_fx->nb_bits_tot_fx;
            Word16 gains[MBANDS_GN], gains_q[MBANDS_GN], mean_ret;
            Word32 rate = rates[next_random() % 4];
            Word16 coder = coders[next_random() & 1], bw = bwidths[next_random() & 1];
            int kind = (int)(next_random() % 4), band = (int)(next_random() % MBANDS_GN);
            if (!wanted("gsc_gain_variants")) continue;
            memcpy(gains, y_gain4, sizeof(gains));
            if (kind == 1) for (int i = 0; i < MBANDS_GN; i++) gains[i] = (Word16)(gains[i] * 3);
            if (kind == 2) gains[band] = add(gains[band], 7000);
            if (kind == 3) gains[band] = sub(gains[band], 7000);
            memcpy(saved_list, st_fx->ind_list_fx, sizeof(saved_list));
            BEFORE_START
            put16("y_gain4", gains, MBANDS_GN); put1("brate", rate); put1("coder_type", coder); put1("bwidth", bw);
            put1("same_buffer", 1);
            put_indices("in_", st_fx);
            BEFORE_END
            EMIT_BEFORE
            memcpy(gains_q, gains, sizeof(gains_q));
            mean_ret = __real_gsc_gainQ_fx(st_fx, gains_q, gains_q, rate, coder, bw);
            arrow();
            put16("y_gain_q", gains_q, MBANDS_GN); put1("ret", mean_ret);
            put_indices("", st_fx);
            end_line();
            out_end();
            memcpy(st_fx->ind_list_fx, saved_list, sizeof(saved_list));
            st_fx->next_ind_fx = saved_next; st_fx->last_ind_fx = saved_last; st_fx->nb_bits_tot_fx = saved_total;
            finished();
        }
    }
    if (record) {
        BEFORE_START
        put16("y_gain4", y_gain4, MBANDS_GN); put1("brate", core_brate); put1("coder_type", coder_type); put1("bwidth", bwidth);
        put1("same_buffer", y_gain4 == y_gainQ);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    ret = __real_gsc_gainQ_fx(st_fx, y_gain4, y_gainQ, core_brate, coder_type, bwidth);
    if (record) {
        arrow();
        put16("y_gain_q", y_gainQ, MBANDS_GN); put1("ret", ret);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
    return ret;
}

void __real_FEC_encode_fx(Encoder_State_fx *st_fx, const Word16 *synth, const Word16 coder_type, Word16 clas, const Word16 *fpit, const Word16 *res, Word16 *last_pulse_pos, const Word16 L_frame, const Word32 total_brate, const Word32 core_brate, const Word16 Q_new, const Word16 shift);
void __wrap_FEC_encode_fx(Encoder_State_fx *st_fx, const Word16 *synth, const Word16 coder_type, Word16 clas, const Word16 *fpit, const Word16 *res, Word16 *last_pulse_pos, const Word16 L_frame, const Word32 total_brate, const Word32 core_brate, const Word16 Q_new, const Word16 shift)
{
    int record = wanted("fec");
    if (!strcmp(capture_function, "fec_variants")) {
        /* the same call at the rates, coder types and classes the FEC side information is sent for,
         * with the synthesis scaled (the energy index clamps) and other pitches and pulse
         * positions, on the state as it was */
        static const Word32 rates[] = {13200, 16400, 24400, 32000};
        static const Word16 coders[] = {VOICED, GENERIC, TRANSITION};
        static const Word16 pulses[] = {0, -77, 130, 300, -300, 5};
        static const Word16 scales[] = {1, 64, 0};
        for (int variant = 0; variant < 8; variant++) {
            Indice_fx saved_list[MAX_NUM_INDICES];
            Word16 saved_next = st_fx->next_ind_fx, saved_last = st_fx->last_ind_fx, saved_total = st_fx->nb_bits_tot_fx;
            Word16 scaled[L_FRAME16k], pitches[5], pos, class_ = (Word16)(next_random() % 7), scale = scales[next_random() % 3];
            Word32 rate = rates[next_random() % 4];
            Word16 coder = coders[next_random() % 3];
            if (!wanted("fec_variants")) continue;
            for (int i = 0; i < L_frame; i++)
                scaled[i] = scale == 0 ? (Word16)(synth[i] / 64) : (Word16)(L_shl(synth[i], 0) * scale > 32767 ? 32767 : (L_shl(synth[i], 0) * scale < -32768 ? -32768 : synth[i] * scale));
            for (int i = 0; i < 5; i++) pitches[i] = (Word16)(random_range(L_frame == L_FRAME ? PIT_MIN : PIT16k_MIN, L_frame == L_FRAME ? PIT_MAX : PIT16k_MAX) << 6);
            pos = pulses[next_random() % 6];
            memcpy(saved_list, st_fx->ind_list_fx, sizeof(saved_list));
            BEFORE_START
            put16("synth", scaled, L_frame); put1("coder_type", coder); put1("clas", class_); put16("fpit", pitches, L_frame / L_SUBFR);
            put16("res", res, L_frame); put1("last_pulse_pos", pos); put1("l_frame", L_frame);
            put1("total_brate", rate); put1("core_brate", rate); put1("q_new", Q_new); put1("shift", shift);
            put_indices("in_", st_fx);
            BEFORE_END
            EMIT_BEFORE
            __real_FEC_encode_fx(st_fx, scaled, coder, class_, pitches, res, &pos, L_frame, rate, rate, Q_new, shift);
            arrow();
            put1("last_pulse_pos", pos);
            put_indices("", st_fx);
            end_line();
            out_end();
            memcpy(st_fx->ind_list_fx, saved_list, sizeof(saved_list));
            st_fx->next_ind_fx = saved_next; st_fx->last_ind_fx = saved_last; st_fx->nb_bits_tot_fx = saved_total;
            finished();
        }
    }
    if (record) {
        BEFORE_START
        put16("synth", synth, L_frame); put1("coder_type", coder_type); put1("clas", clas); put16("fpit", fpit, L_frame / L_SUBFR);
        put16("res", res, L_frame); put1("last_pulse_pos", *last_pulse_pos); put1("l_frame", L_frame);
        put1("total_brate", total_brate); put1("core_brate", core_brate); put1("q_new", Q_new); put1("shift", shift);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_FEC_encode_fx(st_fx, synth, coder_type, clas, fpit, res, last_pulse_pos, L_frame, total_brate, core_brate, Q_new, shift);
    if (record) {
        arrow();
        put1("last_pulse_pos", *last_pulse_pos);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_set_impulse_fx(const Word16 xn_fx[], const Word16 h_orig_fx[], Word16 exc_fx[], Word16 yy1_fx[], Word16 *imp_shape, Word16 *imp_pos, Word32 *gain_trans_fx, Word16 Q_new);
void __wrap_set_impulse_fx(const Word16 xn_fx[], const Word16 h_orig_fx[], Word16 exc_fx[], Word16 yy1_fx[], Word16 *imp_shape, Word16 *imp_pos, Word32 *gain_trans_fx, Word16 Q_new)
{
    int record = wanted("impulse");
    if (record) {
        out_begin();
        put16("xn", xn_fx, L_SUBFR); put16("h", h_orig_fx, L_SUBFR); put1("imp_pos", *imp_pos); put1("q_new", Q_new);
    }
    __real_set_impulse_fx(xn_fx, h_orig_fx, exc_fx, yy1_fx, imp_shape, imp_pos, gain_trans_fx, Q_new);
    if (record) {
        arrow();
        put16("exc", exc_fx, L_SUBFR); put16("yy1", yy1_fx, L_SUBFR); put1("imp_shape", *imp_shape); put1("imp_pos", *imp_pos);
        put1("gain_trans", *gain_trans_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_transition_enc_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 L_frame, const Word16 coder_type, const Word16 i_subfr, Word16 *tc_subfr, Word16 *Jopt_flag, Word16 *position, const Word16 voicing_fx[], const Word16 T_op_fx[], Word16 *T0, Word16 *T0_frac, Word16 *T0_min, Word16 *T0_max, Word16 *exc_fx, Word16 *y1_fx, const Word16 *res_fx, const Word16 *h1_fx, const Word16 *xn_fx, Word16 *xn2_fx, Word16 *gp_cl_fx, Word16 *gain_pit_fx, Word16 *g_corr_fx, Word16 *clip_gain, Word16 **pt_pitch_fx, Word16 *bwe_exc_fx, Word16 Q_new, Word16 shift);
void __wrap_transition_enc_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 L_frame, const Word16 coder_type, const Word16 i_subfr, Word16 *tc_subfr, Word16 *Jopt_flag, Word16 *position, const Word16 voicing_fx[], const Word16 T_op_fx[], Word16 *T0, Word16 *T0_frac, Word16 *T0_min, Word16 *T0_max, Word16 *exc_fx, Word16 *y1_fx, const Word16 *res_fx, const Word16 *h1_fx, const Word16 *xn_fx, Word16 *xn2_fx, Word16 *gp_cl_fx, Word16 *gain_pit_fx, Word16 *g_corr_fx, Word16 *clip_gain, Word16 **pt_pitch_fx, Word16 *bwe_exc_fx, Word16 Q_new, Word16 shift)
{
    int record = wanted("transition");
    Word16 *pitch_buf = *pt_pitch_fx - i_subfr / L_SUBFR;
    if (record) {
        BEFORE_START
        put1("brate", core_brate); put1("l_frame", L_frame); put1("coder_type", coder_type); put1("i_subfr", i_subfr);
        put1("tc_subfr", *tc_subfr); put1("jopt", *Jopt_flag); put1("position", *position);
        put16("voicing", voicing_fx, 3); put16("t_op", T_op_fx, 3);
        put1("t0", *T0); put1("t0_frac", *T0_frac); put1("t0_min", *T0_min); put1("t0_max", *T0_max);
        put16("exc", exc_fx - EXC_HIST, EXC_HIST + L_frame + 1); put16("y1", y1_fx, L_SUBFR); put16("res", res_fx, L_frame);
        put16("h1", h1_fx, L_SUBFR); put16("xn", xn_fx, L_SUBFR); put16("xn2", xn2_fx, L_SUBFR);
        put1("clip_var_is_state", gp_cl_fx == st_fx->clip_var_fx); put16("clip_var", gp_cl_fx, 6);
        put1("gain_pit", *gain_pit_fx); put16("g_corr", g_corr_fx, 4); put1("clip_gain", *clip_gain);
        put16("pitch_buf", pitch_buf, 5);
        put16("bwe_exc", bwe_exc_fx - BWE_HIST, BWE_HIST + BWE_LEN);
        put1("q_new", Q_new); put1("shift", shift);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_transition_enc_fx(st_fx, core_brate, L_frame, coder_type, i_subfr, tc_subfr, Jopt_flag, position, voicing_fx, T_op_fx, T0, T0_frac, T0_min, T0_max, exc_fx, y1_fx, res_fx, h1_fx, xn_fx, xn2_fx, gp_cl_fx, gain_pit_fx, g_corr_fx, clip_gain, pt_pitch_fx, bwe_exc_fx, Q_new, shift);
    if (record) {
        arrow();
        put1("tc_subfr", *tc_subfr); put1("jopt", *Jopt_flag); put1("position", *position);
        put1("t0", *T0); put1("t0_frac", *T0_frac); put1("t0_min", *T0_min); put1("t0_max", *T0_max);
        put16("exc", exc_fx - EXC_HIST, EXC_HIST + L_frame + 1); put16("y1", y1_fx, L_SUBFR); put16("xn2", xn2_fx, L_SUBFR);
        put16("clip_var", gp_cl_fx, 6);
        put1("gain_pit", *gain_pit_fx); put16("g_corr", g_corr_fx, 4); put1("clip_gain", *clip_gain);
        put1("pt_pitch_moved", *pt_pitch_fx - pitch_buf - i_subfr / L_SUBFR);
        put16("pitch_buf", pitch_buf, 5);
        put16("bwe_exc", bwe_exc_fx - BWE_HIST, BWE_HIST + BWE_LEN);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
}

int main(int argc, char **argv)
{
    if (argc < 9 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run FUNCTION STRIDE MAX_RECORDS EVS_cod-arguments\n");
        return 2;
    }
    capture_function = argv[2];
    capture_stride = atol(argv[3]);
    capture_max = atol(argv[4]);
    argv[4] = argv[0];
    fflush(stdout);
    capture_stdout = dup(1);
    capture_null = open("/dev/null", O_WRONLY);
    dup2(capture_null, 1);
    reference_encoder_main(argc - 4, argv + 4);
    return 0;
}
