/* build-flags: -Wl,--wrap=transf_cdbk_enc_fx -Wl,--wrap=gain_enc_SQ_fx -Wl,--wrap=swb_bwe_enc_hr_fx -Wl,--wrap=AVQ_cod_fx -Wl,--wrap=AVQ_encmux_fx -Wl,--wrap=updt_tar_HR_fx */
/* Captures the calls the encoder makes to the transform-domain contribution of the ACELP rates above
 * 24.4 kbit/s (transf_cdbk_enc_fx, with find_cn_fx for the inactive frames), their scalar gain
 * quantiser (gain_enc_SQ_fx), the high rate SWB / FB bandwidth extension (swb_bwe_enc_hr_fx) and the
 * AVQ and target update functions they call (AVQ_cod_fx, AVQ_encmux_fx, updt_tar_HR_fx), from a real
 * run of the unchanged reference encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`),
 * so the Rust ports are proven on inputs and states the encoder actually produces.
 *
 *   fn_enc_hr_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is `transf` (every call), `transf_inactive` (the INACTIVE frames, which take find_cn_fx),
 * `transf_time` (the calls that code the AVQ in the time domain), `transf_nq` (the active calls with the last
 * subquantiser number of the previous subframe set to 15), `gain_sq`, `swb_hr`,
 * `swb_hr_transient` / `swb_hr_fb` (the calls that took the transient branch / the FB extension),
 * `swb_hr_boost` (every call with more unused core bits than the encoder has),
 * `transf_dct` (the DCT domain AVQ), `avq_cod`, `avq_encmux`, `avq_encmux_overflow` (the calls that cleared a subvector for lack of
 * bits) or `updt_hr`. Every STRIDE-th call is recorded up to MAX_RECORDS records, one line each,
 * `inputs -> outputs` in the format of harness.h: for swb_hr the whole encoder state before (` in.`)
 * and after (` st.`), for the others the inputs and outputs, the list of indices before (` in_`) and
 * after, and the state fields the function owns. The encoder's own console output is discarded. */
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

static int starts(const char *name) { return !strncmp(capture_function, name, strlen(name)); }

/* the call is recorded when it is the STRIDE-th one of FUNCTION's family */
static int wanted(int family_matches)
{
    int record;
    if (!family_matches) return 0;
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

/* ---- transf_cdbk_enc_fx ---- */

void __real_transf_cdbk_enc_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 extl, const Word16 coder_type, const Word16 harm_flag_acelp, const Word16 i_subfr, const Word16 tc_subfr, Word16 cn[], Word16 exc[], const Word16 *p_Aq, const Word16 Ap[], const Word16 h1[], Word16 xn[], Word16 xn2[], Word16 y1[], const Word16 y2[], const Word16 Es_pred, Word16 *gain_pit, const Word32 gain_code, Word16 g_corr[], const Word16 clip_gain, Word16 *mem_deemp, Word16 *mem_preemp, Word16 *gain_preQ, Word16 code_preQ[], Word16 *unbits, const Word16 Q_new, const Word16 shift);
void __wrap_transf_cdbk_enc_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 extl, const Word16 coder_type, const Word16 harm_flag_acelp, const Word16 i_subfr, const Word16 tc_subfr, Word16 cn[], Word16 exc[], const Word16 *p_Aq, const Word16 Ap[], const Word16 h1[], Word16 xn[], Word16 xn2[], Word16 y1[], const Word16 y2[], const Word16 Es_pred, Word16 *gain_pit, const Word32 gain_code, Word16 g_corr[], const Word16 clip_gain, Word16 *mem_deemp, Word16 *mem_preemp, Word16 *gain_preQ, Word16 code_preQ[], Word16 *unbits, const Word16 Q_new, const Word16 shift)
{
    int time_domain = coder_type != INACTIVE && core_brate <= ACELP_32k && core_brate > ACELP_24k40 && !harm_flag_acelp;
    int family = starts("transf") && (!strcmp(capture_function, "transf") || (!strcmp(capture_function, "transf_inactive") && coder_type == INACTIVE) || (!strcmp(capture_function, "transf_time") && time_domain) || (!strcmp(capture_function, "transf_dct") && !time_domain && coder_type != INACTIVE));
    int record = wanted(family || (!strcmp(capture_function, "transf_nq") && coder_type != INACTIVE));
    if (record && !strcmp(capture_function, "transf_nq")) {
        /* the last subquantiser number of the previous subframe far above the first one of this
         * subframe lowers the preemphasis memory (an extreme onset at the subframe boundary, which the
         * conformance inputs seldom produce); the encoder carries on from the state the call leaves */
        st_fx->last_nq_preQ_fx = 15;
    }
    if (record) {
        BEFORE_START
        put1("brate", core_brate); put1("extl", extl); put1("coder_type", coder_type); put1("harm_flag", harm_flag_acelp);
        put1("i_subfr", i_subfr); put1("tc_subfr", tc_subfr);
        put16("cn", cn, L_SUBFR);
        put16("exc", exc + i_subfr, L_SUBFR);
        put16("p_aq", p_Aq, M + 1); put16("ap", Ap, M + 1); put16("h1", h1, L_SUBFR);
        put16("xn", xn, L_SUBFR); put16("y1", y1, L_SUBFR); put16("y2", y2, L_SUBFR);
        put1("es_pred", Es_pred); put1("gain_pit", *gain_pit); put1("gain_code", gain_code);
        put1("clip_gain", clip_gain); put1("mem_deemp", *mem_deemp); put1("mem_preemp", *mem_preemp);
        put1("unbits", *unbits); put1("q_new", Q_new); put1("shift", shift);
        put1("last_nq_pre_q", st_fx->last_nq_preQ_fx); put1("use_acelp_preq", st_fx->use_acelp_preq);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_transf_cdbk_enc_fx(st_fx, core_brate, extl, coder_type, harm_flag_acelp, i_subfr, tc_subfr, cn, exc, p_Aq, Ap, h1, xn, xn2, y1, y2, Es_pred, gain_pit, gain_code, g_corr, clip_gain, mem_deemp, mem_preemp, gain_preQ, code_preQ, unbits, Q_new, shift);
    if (record) {
        arrow();
        put16("cn", cn, L_SUBFR); put16("xn", xn, L_SUBFR); put16("y1", y1, L_SUBFR);
        if (coder_type != INACTIVE) { put16("xn2", xn2, L_SUBFR); put16("g_corr", g_corr, 4); }
        put1("gain_pit", *gain_pit); put1("mem_deemp", *mem_deemp); put1("mem_preemp", *mem_preemp);
        put1("gain_pre_q", *gain_preQ); put16("code_pre_q", code_preQ, L_SUBFR); put1("unbits", *unbits);
        put1("last_nq_pre_q", st_fx->last_nq_preQ_fx); put1("use_acelp_preq", st_fx->use_acelp_preq);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
}

/* ---- gain_enc_SQ_fx ---- */

void __real_gain_enc_SQ_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 coder_type, const Word16 i_subfr, const Word16 tc_subfr, const Word16 *xn, const Word16 *yy1, const Word16 *y2, const Word16 *code, const Word16 Es_pred, Word16 *gain_pit, Word32 *gain_code, Word16 *gain_inov, Word32 *norm_gain_code, Word16 *g_corr, const Word16 clip_gain, const Word16 Q_xn);
void __wrap_gain_enc_SQ_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 coder_type, const Word16 i_subfr, const Word16 tc_subfr, const Word16 *xn, const Word16 *yy1, const Word16 *y2, const Word16 *code, const Word16 Es_pred, Word16 *gain_pit, Word32 *gain_code, Word16 *gain_inov, Word32 *norm_gain_code, Word16 *g_corr, const Word16 clip_gain, const Word16 Q_xn)
{
    int record = wanted(!strcmp(capture_function, "gain_sq"));
    if (!strcmp(capture_function, "gain_sq_clip")) {
        /* the same call with each pitch gain clipping flag (the conformance inputs seldom raise it), on the
         * state as it was (restored afterwards) */
        for (Word16 variant = 1; variant <= 2; variant++) {
            Indice_fx saved_list[MAX_NUM_INDICES];
            Word16 saved_next = st_fx->next_ind_fx, saved_last = st_fx->last_ind_fx, saved_total = st_fx->nb_bits_tot_fx;
            Word16 pit = 0, inov = 0, g_corr_copy[10];
            Word32 code_gain = 0, norm = 0;
            if (!wanted(1)) continue;
            memcpy(saved_list, st_fx->ind_list_fx, sizeof(saved_list));
            memcpy(g_corr_copy, g_corr, sizeof(g_corr_copy));
            BEFORE_START
            put1("brate", core_brate); put1("coder_type", coder_type); put1("i_subfr", i_subfr); put1("tc_subfr", tc_subfr);
            put16("xn", xn, L_SUBFR); put16("y1", yy1, L_SUBFR); put16("y2", y2, L_SUBFR); put16("code", code, L_SUBFR);
            put1("es_pred", Es_pred); put16("g_corr", g_corr_copy, 4); put1("clip", variant); put1("q_xn", Q_xn);
            put_indices("in_", st_fx);
            BEFORE_END
            EMIT_BEFORE
            __real_gain_enc_SQ_fx(st_fx, core_brate, coder_type, i_subfr, tc_subfr, xn, yy1, y2, code, Es_pred, &pit, &code_gain, &inov, &norm, g_corr_copy, variant, Q_xn);
            arrow();
            put1("gain_pit", pit); put1("gain_code", code_gain); put1("gain_inov", inov); put1("norm_gain_code", norm);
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
        put1("brate", core_brate); put1("coder_type", coder_type); put1("i_subfr", i_subfr); put1("tc_subfr", tc_subfr);
        put16("xn", xn, L_SUBFR); put16("y1", yy1, L_SUBFR); put16("y2", y2, L_SUBFR); put16("code", code, L_SUBFR);
        put1("es_pred", Es_pred); put16("g_corr", g_corr, 4); put1("clip", clip_gain); put1("q_xn", Q_xn);
        put_indices("in_", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_gain_enc_SQ_fx(st_fx, core_brate, coder_type, i_subfr, tc_subfr, xn, yy1, y2, code, Es_pred, gain_pit, gain_code, gain_inov, norm_gain_code, g_corr, clip_gain, Q_xn);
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

/* ---- AVQ_cod_fx / AVQ_encmux_fx / updt_tar_HR_fx ---- */

void __real_AVQ_cod_fx(const Word16 xri[], Word16 xriq[], const Word16 NB_BITS, const Word16 Nsv, const Word16 Q_in);
void __wrap_AVQ_cod_fx(const Word16 xri[], Word16 xriq[], const Word16 NB_BITS, const Word16 Nsv, const Word16 Q_in)
{
    int record = wanted(!strcmp(capture_function, "avq_cod"));
    if (record) {
        BEFORE_START
        put16("xri", xri, Nsv * 8); put1("nb_bits", NB_BITS); put1("nsv", Nsv); put1("q_in", Q_in);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_AVQ_cod_fx(xri, xriq, NB_BITS, Nsv, Q_in);
    if (record) {
        arrow();
        put16("xriq", xriq, Nsv * 9);
        end_line();
        out_end();
        finished();
    }
}

void __real_AVQ_encmux_fx(Encoder_State_fx *st_fx, const Word16 extl, Word16 xriq[], Word16 *nb_bits, const Word16 Nsv, Word16 nq_out[]);
void __wrap_AVQ_encmux_fx(Encoder_State_fx *st_fx, const Word16 extl, Word16 xriq[], Word16 *nb_bits, const Word16 Nsv, Word16 nq_out[])
{
    Word16 before[NSV_MAX * 9];
    int record = starts("avq_encmux") && capture_records < capture_max;
    int conditional = !strcmp(capture_function, "avq_encmux_overflow");
    char *before_text = NULL;
    size_t before_length = 0;
    if (!conditional) record = wanted(!strcmp(capture_function, "avq_encmux"));
    if (record) {
        FILE *before_saved = stdout;
        FILE *before_memory = open_memstream(&before_text, &before_length);
        memcpy(before, xriq, Nsv * 9 * sizeof(Word16));
        fflush(stdout);
        stdout = before_memory;
        put1("extl", extl); put16("xriq", xriq, Nsv * 9); put1("nb_bits", *nb_bits); put1("nsv", Nsv);
        put_indices("in_", st_fx);
        fflush(stdout);
        fclose(before_memory);
        stdout = before_saved;
    }
    __real_AVQ_encmux_fx(st_fx, extl, xriq, nb_bits, Nsv, nq_out);
    if (record) {
        int cleared = 0;
        for (int i = 0; i < Nsv * 8; i++) if (before[i] != xriq[i]) cleared = 1;
        if (conditional && !cleared) { free(before_text); return; }
        out_begin();
        fputs(before_text, stdout);
        free(before_text);
        arrow();
        put16("xriq", xriq, Nsv * 9); put1("nb_bits", *nb_bits); put16("nq", nq_out, Nsv);
        put_indices("", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_updt_tar_HR_fx(const Word16 *x, Word16 *x2, const Word16 *y, const Word16 gain, const Word16 Qx, const Word16 L);
void __wrap_updt_tar_HR_fx(const Word16 *x, Word16 *x2, const Word16 *y, const Word16 gain, const Word16 Qx, const Word16 L)
{
    int record = wanted(!strcmp(capture_function, "updt_hr"));
    int in_place = x == x2;
    if (record) {
        BEFORE_START
        put1("in_place", in_place); put16("x", x, L); put16("y", y, L); put1("gain", gain); put1("qx", Qx); put1("l", L);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_updt_tar_HR_fx(x, x2, y, gain, Qx, L);
    if (record) {
        arrow();
        put16("x2", x2, L);
        end_line();
        out_end();
        finished();
    }
}

/* ---- swb_bwe_enc_hr_fx ---- */

void __real_swb_bwe_enc_hr_fx(Encoder_State_fx *st_fx, Word16 *new_input_fx, Word16 new_input_fx_exp, const Word16 input_frame, const Word16 coder_type, const Word16 unbits);
void __wrap_swb_bwe_enc_hr_fx(Encoder_State_fx *st_fx, Word16 *new_input_fx, Word16 new_input_fx_exp, const Word16 input_frame, const Word16 coder_type, const Word16 core_unbits)
{
    /* `swb_hr_boost` hands the extension 40, 80, 120 or 160 more unused core bits than the encoder has,
     * so that the budget above NBITS_THRESH_BWE_HR and the second stage coding of the non-transient
     * frames are reached (the conformance inputs leave a few bits unused only); the encoder carries on
     * from the state the call leaves, so later calls see a consistent reference run */
    const Word16 unbits = (Word16)(core_unbits + (!strcmp(capture_function, "swb_hr_boost") ? 40 * (1 + capture_calls % 4) : 0));
    int conditional = (!strcmp(capture_function, "swb_hr_transient") || !strcmp(capture_function, "swb_hr_fb")) && capture_records < capture_max;
    int record = wanted(!strcmp(capture_function, "swb_hr") || !strcmp(capture_function, "swb_hr_boost")) || conditional;
    char *before_text = NULL;
    size_t before_length = 0;
    if (record) {
        FILE *before_saved = stdout;
        FILE *before_memory = open_memstream(&before_text, &before_length);
        fflush(stdout);
        stdout = before_memory;
        rd_record_cldfb(st_fx);
        put1("new_input_at", new_input_fx - st_fx->input_buff);
        put1("new_input_exp", new_input_fx_exp);
        put1("input_frame", input_frame);
        put1("coder_type", coder_type);
        put1("unbits", unbits);
        rd_dump_EncoderState(" in.", st_fx);
        fflush(stdout);
        fclose(before_memory);
        stdout = before_saved;
    }
    __real_swb_bwe_enc_hr_fx(st_fx, new_input_fx, new_input_fx_exp, input_frame, coder_type, unbits);
    if (record) {
        /* the transient flag is the first indice the call pushes (IND_HR_IS_TRANSIENT) */
        int transient_bit = st_fx->ind_list_fx[IND_HR_IS_TRANSIENT].value;
        if ((!strcmp(capture_function, "swb_hr_transient") && !transient_bit) || (!strcmp(capture_function, "swb_hr_fb") && st_fx->extl_fx != FB_BWE_HIGHRATE)) { free(before_text); return; }
        out_begin();
        fputs(before_text, stdout);
        free(before_text);
        arrow();
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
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
