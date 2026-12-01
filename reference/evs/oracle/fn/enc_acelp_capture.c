/* build-flags: -Wl,--wrap=inov_encode_fx -Wl,--wrap=gain_enc_amr_wb_fx -Wl,--wrap=Interpol_4 */
/* Capture of the calls the encoder makes to the innovation encoder, the AMR-WB gain quantiser and
 * Interpol_4, from a real run of the unchanged reference encoder (lib_enc/encoder.c, compiled in as
 * `reference_encoder_main`) over a conformance input, so the Rust ports are proven on inputs the
 * encoder actually produces (the whole call tree below inov_encode_fx runs on them: the search, the
 * pulse indexing and the list of indices).
 *
 *   fn_enc_acelp_capture run MAX_FRAMES <EVS_cod arguments>
 *
 * One line per call, `call=N <inputs> -> <outputs>` (N as below). The run stops after MAX_FRAMES
 * frames; the encoder's own console output is discarded. */
#include "harness.h"
#include <fcntl.h>
#include <unistd.h>

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

#define CALL_INOV 1
#define CALL_GAIN 2
#define CALL_INTERPOL4 3

static long max_frames;
static int out_fd = -1, null_fd = -1;

static void line_begin(int call)
{
    fflush(stdout);
    dup2(out_fd, 1);
    printf("call=%d", call);
}

static void line_end(void)
{
    printf("\n");
    fflush(stdout);
    dup2(null_fd, 1);
}

static void check_frame_limit(void)
{
    if (frame >= max_frames) {
        fflush(stdout);
        exit(0);
    }
}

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

Word16 __real_inov_encode_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 Opt_AMR_WB, const Word16 L_frame,
                             const Word16 last_L_frame, const Word16 coder_type, const Word16 bwidth, const Word16 sharpFlag,
                             const Word16 i_subfr, const Word16 tc_subfr, const Word16 *p_Aq, const Word16 gain_pit, Word16 *cn,
                             const Word16 *exc, Word16 *h2, const Word16 tilt_code, const Word16 pt_pitch, const Word16 *xn2,
                             Word16 *code, Word16 *y2, Word16 *unbits, Word16 shift);
Word16 __wrap_inov_encode_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 Opt_AMR_WB, const Word16 L_frame,
                             const Word16 last_L_frame, const Word16 coder_type, const Word16 bwidth, const Word16 sharpFlag,
                             const Word16 i_subfr, const Word16 tc_subfr, const Word16 *p_Aq, const Word16 gain_pit, Word16 *cn,
                             const Word16 *exc, Word16 *h2, const Word16 tilt_code, const Word16 pt_pitch, const Word16 *xn2,
                             Word16 *code, Word16 *y2, Word16 *unbits, Word16 shift)
{
    Word16 cn_in[L_SUBFR], h2_in[L_SUBFR], exc_in[L_SUBFR], p_aq_in[M + 1], xn2_in[L_SUBFR], unbits_in, ret;
    Flag carry_in = Carry;
    char *before = NULL;
    size_t before_length = 0;
    FILE *saved = stdout;
    check_frame_limit();
    memcpy(cn_in, cn, sizeof(cn_in));
    memcpy(h2_in, h2, sizeof(h2_in));
    memcpy(exc_in, exc + i_subfr, sizeof(exc_in));
    memcpy(p_aq_in, p_Aq, sizeof(p_aq_in));
    memcpy(xn2_in, xn2, sizeof(xn2_in));
    unbits_in = *unbits;
    /* the list of indices before the call, into memory */
    {
        FILE *memory = open_memstream(&before, &before_length);
        fflush(stdout);
        stdout = memory;
        put_indices("in_", st_fx);
        fflush(stdout);
        fclose(memory);
        stdout = saved;
    }
    ret = __real_inov_encode_fx(st_fx, core_brate, Opt_AMR_WB, L_frame, last_L_frame, coder_type, bwidth, sharpFlag, i_subfr,
                                tc_subfr, p_Aq, gain_pit, cn, exc, h2, tilt_code, pt_pitch, xn2, code, y2, unbits, shift);
    line_begin(CALL_INOV);
    put1("brate", core_brate); put1("amr", Opt_AMR_WB); put1("l_frame", L_frame); put1("last_l_frame", last_L_frame);
    put1("coder_type", coder_type); put1("bwidth", bwidth); put1("sharp", sharpFlag); put1("i_subfr", i_subfr);
    put1("tc_subfr", tc_subfr); put16("p_aq", p_aq_in, M + 1); put1("gain_pit", gain_pit); put16("cn", cn_in, L_SUBFR);
    put16("exc", exc_in, L_SUBFR); put16("h2", h2_in, L_SUBFR); put1("tilt", tilt_code); put1("pitch", pt_pitch);
    put16("xn2", xn2_in, L_SUBFR); put1("unbits", unbits_in); put1("shift", shift); put1("carry", carry_in);
    fputs(before, stdout);
    free(before);
    arrow();
    put16("cn", cn, L_SUBFR); put16("h2", h2, L_SUBFR); put16("code", code, L_SUBFR); put16("y2", y2, L_SUBFR);
    put1("unbits", *unbits); put1("ret", ret); put1("carry", Carry); put_indices("", st_fx);
    line_end();
    return ret;
}

void __real_gain_enc_amr_wb_fx(Encoder_State_fx *st, const Word16 *xn, const Word16 Q_xn, const Word16 *yy1, const Word16 *y2,
                               const Word16 *code, const Word32 core_brate, Word16 *gain_pit, Word32 *gain_code,
                               Word16 *gain_inov, Word32 *norm_gain_code, Word16 *g_coeff, const Word16 clip_gain,
                               Word16 *past_qua_en);
void __wrap_gain_enc_amr_wb_fx(Encoder_State_fx *st, const Word16 *xn, const Word16 Q_xn, const Word16 *yy1, const Word16 *y2,
                               const Word16 *code, const Word32 core_brate, Word16 *gain_pit, Word32 *gain_code,
                               Word16 *gain_inov, Word32 *norm_gain_code, Word16 *g_coeff, const Word16 clip_gain,
                               Word16 *past_qua_en)
{
    Word16 xn_in[L_SUBFR], yy1_in[L_SUBFR], y2_in[L_SUBFR], code_in[L_SUBFR], g_coeff_in[4], past_in[4], gain_pit_in = *gain_pit;
    char *before = NULL;
    size_t before_length = 0;
    FILE *saved = stdout;
    check_frame_limit();
    memcpy(xn_in, xn, sizeof(xn_in));
    memcpy(yy1_in, yy1, sizeof(yy1_in));
    memcpy(y2_in, y2, sizeof(y2_in));
    memcpy(code_in, code, sizeof(code_in));
    memcpy(g_coeff_in, g_coeff, sizeof(g_coeff_in));
    memcpy(past_in, past_qua_en, sizeof(past_in));
    {
        FILE *memory = open_memstream(&before, &before_length);
        fflush(stdout);
        stdout = memory;
        put_indices("in_", st);
        fflush(stdout);
        fclose(memory);
        stdout = saved;
    }
    __real_gain_enc_amr_wb_fx(st, xn, Q_xn, yy1, y2, code, core_brate, gain_pit, gain_code, gain_inov, norm_gain_code, g_coeff,
                              clip_gain, past_qua_en);
    line_begin(CALL_GAIN);
    put16("xn", xn_in, L_SUBFR); put1("q_xn", Q_xn); put16("yy1", yy1_in, L_SUBFR); put16("y2", y2_in, L_SUBFR);
    put16("code", code_in, L_SUBFR); put1("brate", core_brate); put1("gain_pit", gain_pit_in); put16("g_corr", g_coeff_in, 4);
    put1("clip", clip_gain); put16("past", past_in, 4);
    fputs(before, stdout);
    free(before);
    arrow();
    put1("gain_pit", *gain_pit); put1("gain_code", *gain_code); put1("gain_inov", *gain_inov);
    put1("norm_gain_code", *norm_gain_code); put16("past", past_qua_en, 4);
    put_indices("", st);
    line_end();
}

Word16 __real_Interpol_4(Word16 *x, Word16 frac);
Word16 __wrap_Interpol_4(Word16 *x, Word16 frac)
{
    static long interpol_calls;
    Word16 window[8], ret = __real_Interpol_4(x, frac);
    /* the open-loop search calls it thousands of times a frame: every 16th call is enough */
    if (interpol_calls++ % 16) return ret;
    memcpy(window, x - L_INTERPOL1 + 1, sizeof(window));
    line_begin(CALL_INTERPOL4);
    put16("window", window, 8); put1("frac", frac);
    arrow();
    put1("ret", ret);
    line_end();
    return ret;
}

int main(int argc, char **argv)
{
    if (argc < 7 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run MAX_FRAMES EVS_cod-arguments\n");
        return 2;
    }
    max_frames = atol(argv[2]);
    argv[2] = argv[0];
    fflush(stdout);
    out_fd = dup(1);
    null_fd = open("/dev/null", O_WRONLY);
    dup2(null_fd, 1);
    reference_encoder_main(argc - 2, argv + 2);
    return 0;
}
