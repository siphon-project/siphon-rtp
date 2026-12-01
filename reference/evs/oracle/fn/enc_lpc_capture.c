/* build-flags: -Wl,--wrap=analy_lp_AMR_WB_fx -Wl,--wrap=adapt_lag_wind -Wl,--wrap=E_LPC_a_lsf_isf_conversion -Wl,--wrap=isf_enc_amr_wb_fx -Wl,--wrap=weight_a_subfr_fx -Wl,--wrap=calc_residu_fx -Wl,--wrap=find_targets_fx -Wl,--wrap=corr_xh_fx -Wl,--wrap=updt_tar_fx -Wl,--wrap=Est_tilt2 -Wl,--wrap=write_indices_fx */
/* Capture of the calls the AMR-WB IO encoder makes to the lpc bundle's functions, from a real run of
 * the unchanged reference encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`) over a
 * conformance input, so the Rust ports are proven on inputs the encoder actually produces.
 *
 *   fn_enc_lpc_capture run MAX_FRAMES STATE_STRIDE <EVS_cod arguments>
 *
 * One line per call, `call=N <inputs> -> <outputs>` (N as in tests/evs_fn_oracle/enc_lpc.rs). The
 * functions that take the encoder state print it whole before the call (`in.`) and, after the call,
 * only the fields that changed (`st.`), on every STATE_STRIDE-th call and always on the branches that
 * are rare in a real run (SID frames, rate switching, DTX hangover; the rate switching flag of the
 * ISF quantizer is raised by this harness on every ninth call, see below). The run stops after
 * MAX_FRAMES frames. The encoder's own console output is discarded. */
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

#define CALL_ANALY_LP 1
#define CALL_ADAPT_LAG_WIND 2
#define CALL_A_LSF_ISF 3
#define CALL_ISF_ENC 4
#define CALL_WEIGHT_A_SUBFR 5
#define CALL_CALC_RESIDU 6
#define CALL_FIND_TARGETS 7
#define CALL_CORR_XH 8
#define CALL_UPDT_TAR 9
#define CALL_EST_TILT2 10

static long max_frames;
static long state_stride = 1;
static int out_fd = -1, null_fd = -1;
static long state_calls[16];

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

/* The whole state dump of `st` with prefix `pre` into a malloc'd string. */
static char *dump_to_string(Encoder_State_fx *st, const char *pre)
{
    char *buffer = NULL;
    size_t length = 0;
    FILE *saved = stdout;
    FILE *memory = open_memstream(&buffer, &length);
    fflush(stdout);
    stdout = memory;
    rd_record_cldfb(st);
    rd_dump_EncoderState(pre, st);
    fflush(stdout);
    fclose(memory);
    stdout = saved;
    return buffer;
}

/* Print the fields of `after` (prefix "st.") whose values differ from `before` (prefix "in."). Both
 * are the same walk of the same state, so the tokens line up one to one. */
static void print_changed(const char *before, const char *after)
{
    const char *b = before, *a = after;
    while (*a) {
        const char *a_end = strchr(a + 1, ' ');
        const char *b_end = strchr(b + 1, ' ');
        size_t a_length = a_end ? (size_t)(a_end - a) : strlen(a);
        size_t b_length = b_end ? (size_t)(b_end - b) : strlen(b);
        const char *a_value = memchr(a, '=', a_length);
        const char *b_value = memchr(b, '=', b_length);
        if (!a_value || !b_value) { fprintf(stderr, "state dump token without a value: [%.*s] [%.*s]\n", (int)a_length, a, (int)b_length, b); exit(1); }
        if (a_length - (size_t)(a_value - a) != b_length - (size_t)(b_value - b)
            || memcmp(a_value, b_value, a_length - (size_t)(a_value - a)) != 0)
            fwrite(a, 1, a_length, stdout);
        if (!a_end) break;
        if (!b_end) { fprintf(stderr, "state dumps differ in length\n"); exit(1); }
        a = a_end;
        b = b_end;
    }
}

/* Whether this state-taking call is printed: every stride-th call and, when `rare`, always. */
static int state_call_wanted(int call, int rare)
{
    return (state_calls[call]++ % state_stride == 0) || rare;
}

void __real_analy_lp_AMR_WB_fx(const Word16 speech[], Word32 *ener, Word16 A[], Word16 epsP_h[], Word16 epsP_l[], Word16 isp_new[], Word16 isp_old[], Word16 isf_new[], Word16 Top, Word16 Tnc, Word16 Q_new, Word16 *Q_r);
void __wrap_analy_lp_AMR_WB_fx(const Word16 speech[], Word32 *ener, Word16 A[], Word16 epsP_h[], Word16 epsP_l[], Word16 isp_new[], Word16 isp_old[], Word16 isf_new[], Word16 Top, Word16 Tnc, Word16 Q_new, Word16 *Q_r)
{
    Word16 speech_in[384], isp_old_in[M];
    check_frame_limit();
    memcpy(speech_in, speech - L_SUBFR, sizeof(speech_in));
    memcpy(isp_old_in, isp_old, sizeof(isp_old_in));
    __real_analy_lp_AMR_WB_fx(speech, ener, A, epsP_h, epsP_l, isp_new, isp_old, isf_new, Top, Tnc, Q_new, Q_r);
    line_begin(CALL_ANALY_LP);
    put16("speech", speech_in, 384);
    put16("isp_old", isp_old_in, M);
    put1("top", Top); put1("tnc", Tnc); put1("q_new", Q_new);
    arrow();
    put32("ener", ener, 1);
    put16("a", A, 4 * (M + 1));
    put16("eps_p_h", epsP_h, M + 1);
    put16("eps_p_l", epsP_l, M + 1);
    put16("isp_new", isp_new, M);
    put16("isp_old_out", isp_old, M);
    put16("isf_new", isf_new, M);
    put16("q_r", Q_r, 1);
    line_end();
}

void __real_adapt_lag_wind(Word16 r_h[], Word16 r_l[], Word16 m, const Word16 Top, const Word16 Tnc, Word32 sr);
void __wrap_adapt_lag_wind(Word16 r_h[], Word16 r_l[], Word16 m, const Word16 Top, const Word16 Tnc, Word32 sr)
{
    Word16 r_h_in[M + 1], r_l_in[M + 1];
    memcpy(r_h_in, r_h, sizeof(r_h_in));
    memcpy(r_l_in, r_l, sizeof(r_l_in));
    __real_adapt_lag_wind(r_h, r_l, m, Top, Tnc, sr);
    line_begin(CALL_ADAPT_LAG_WIND);
    put16("r_h", r_h_in, M + 1); put16("r_l", r_l_in, M + 1);
    put1("m", m); put1("top", Top); put1("tnc", Tnc); put1("sr", sr);
    arrow();
    put16("r_h_out", r_h, M + 1); put16("r_l_out", r_l, M + 1);
    line_end();
}

void __real_E_LPC_a_lsf_isf_conversion(Word16 *lpcCoeffs, Word16 *lsf, const Word16 *old_lsf, Word16 lpcOrder, Word8 lpcRep);
void __wrap_E_LPC_a_lsf_isf_conversion(Word16 *lpcCoeffs, Word16 *lsf, const Word16 *old_lsf, Word16 lpcOrder, Word8 lpcRep)
{
    Word16 lpc_in[M + 1], old_in[M];
    memcpy(lpc_in, lpcCoeffs, sizeof(lpc_in));
    memcpy(old_in, old_lsf, sizeof(old_in));
    __real_E_LPC_a_lsf_isf_conversion(lpcCoeffs, lsf, old_lsf, lpcOrder, lpcRep);
    line_begin(CALL_A_LSF_ISF);
    put16("lpc", lpc_in, M + 1); put16("old_lsf", old_in, M);
    put1("order", lpcOrder); put1("rep", lpcRep);
    arrow();
    put16("lsf", lsf, M);
    line_end();
}

void __real_isf_enc_amr_wb_fx(Encoder_State_fx *st, Word16 *isf_new, Word16 *isp_new, Word16 *Aq, Word16 *stab_fac);
void __wrap_isf_enc_amr_wb_fx(Encoder_State_fx *st, Word16 *isf_new, Word16 *isp_new, Word16 *Aq, Word16 *stab_fac)
{
    int sid = st->core_brate_fx == SID_1k75;
    /* The conformance inputs never raise rate_switching_reset in an AMR-WB IO frame this early in the
     * run (the branches that set it need a switch from the 16 kHz core with a changed LSP set, or a
     * narrow-band input), so every ninth quantization is run with it raised, as a switch would leave
     * it: lsf_old / lsp_old are replaced by the new vectors before the interpolation. */
    if (!sid && state_calls[CALL_ISF_ENC] % 9 == 4) st->rate_switching_reset = 1;
    int wanted = state_call_wanted(CALL_ISF_ENC, sid || st->rate_switching_reset);
    Word16 isf_in[M], isp_in[M];
    char *before = NULL, *after;
    memcpy(isf_in, isf_new, sizeof(isf_in));
    memcpy(isp_in, isp_new, sizeof(isp_in));
    if (wanted) before = dump_to_string(st, "in.");
    __real_isf_enc_amr_wb_fx(st, isf_new, isp_new, Aq, stab_fac);
    if (!wanted) return;
    after = dump_to_string(st, "st.");
    line_begin(CALL_ISF_ENC);
    put16("isf", isf_in, M); put16("isp", isp_in, M);
    fputs(before, stdout);
    arrow();
    put16("isf_out", isf_new, M); put16("isp_out", isp_new, M);
    if (!sid) put16("aq", Aq, 4 * (M + 1));
    print_changed(before, after);
    line_end();
    free(before); free(after);
}

void __real_weight_a_subfr_fx(const Word16 nb_subfr, const Word16 *A, Word16 *Aw, const Word16 gamma, const Word16 order);
void __wrap_weight_a_subfr_fx(const Word16 nb_subfr, const Word16 *A, Word16 *Aw, const Word16 gamma, const Word16 order)
{
    int count = nb_subfr * (order + 1);
    Word16 a_in[NB_SUBFR16k * (M + 1)];
    memcpy(a_in, A, count * sizeof(Word16));
    __real_weight_a_subfr_fx(nb_subfr, A, Aw, gamma, order);
    line_begin(CALL_WEIGHT_A_SUBFR);
    put16("a", a_in, count);
    put1("nb_subfr", nb_subfr); put1("gamma", gamma); put1("order", order);
    arrow();
    put16("aw", Aw, count);
    line_end();
}

void __real_calc_residu_fx(Encoder_State_fx *st, const Word16 *speech, Word16 *res, const Word16 *p_Aq, const Word16 vad_hover_flag, const Word16 vad_flag_dtx);
void __wrap_calc_residu_fx(Encoder_State_fx *st, const Word16 *speech, Word16 *res, const Word16 *p_Aq, const Word16 vad_hover_flag, const Word16 vad_flag_dtx)
{
    int rare = st->Opt_DTX_ON_fx && (vad_hover_flag || vad_flag_dtx);
    int wanted = state_call_wanted(CALL_CALC_RESIDU, rare);
    int subframes = st->L_frame_fx / L_SUBFR;
    Word16 speech_in[M + L_FRAME16k], p_aq_in[NB_SUBFR16k * (M + 1)];
    char *before = NULL, *after;
    if (wanted) {
        memcpy(speech_in, speech - M, (M + st->L_frame_fx) * sizeof(Word16));
        memcpy(p_aq_in, p_Aq, subframes * (M + 1) * sizeof(Word16));
        before = dump_to_string(st, "in.");
    }
    __real_calc_residu_fx(st, speech, res, p_Aq, vad_hover_flag, vad_flag_dtx);
    if (!wanted) return;
    after = dump_to_string(st, "st.");
    line_begin(CALL_CALC_RESIDU);
    put16("speech", speech_in, M + st->L_frame_fx);
    put16("p_aq", p_aq_in, subframes * (M + 1));
    put1("vad_hover_flag", vad_hover_flag); put1("vad_flag_dtx", vad_flag_dtx);
    fputs(before, stdout);
    arrow();
    put16("res", res, st->L_frame_fx);
    print_changed(before, after);
    line_end();
    free(before); free(after);
}

void __real_find_targets_fx(const Word16 *speech, const Word16 *mem_syn, const Word16 i_subfr, Word16 *mem_w0, const Word16 *p_Aq, const Word16 *res, const Word16 L_subfr, const Word16 *Ap, Word16 tilt_fac, Word16 *xn, Word16 *cn, Word16 *h1);
void __wrap_find_targets_fx(const Word16 *speech, const Word16 *mem_syn, const Word16 i_subfr, Word16 *mem_w0, const Word16 *p_Aq, const Word16 *res, const Word16 L_subfr, const Word16 *Ap, Word16 tilt_fac, Word16 *xn, Word16 *cn, Word16 *h1)
{
    Word16 speech_in[M], mem_syn_in[M], p_aq_in[M + 1], ap_in[M + 1], res_in[320], mem_w0_in = *mem_w0;
    memcpy(speech_in, speech + i_subfr - M, sizeof(speech_in));
    memcpy(mem_syn_in, mem_syn, sizeof(mem_syn_in));
    memcpy(p_aq_in, p_Aq, sizeof(p_aq_in));
    memcpy(ap_in, Ap, sizeof(ap_in));
    memcpy(res_in, res + i_subfr, L_subfr * sizeof(Word16));
    __real_find_targets_fx(speech, mem_syn, i_subfr, mem_w0, p_Aq, res, L_subfr, Ap, tilt_fac, xn, cn, h1);
    line_begin(CALL_FIND_TARGETS);
    put16("speech", speech_in, M); put16("mem_syn", mem_syn_in, M);
    put1("i_subfr", i_subfr); put1("mem_w0", mem_w0_in);
    put16("p_aq", p_aq_in, M + 1); put16("res", res_in, L_subfr); put16("ap", ap_in, M + 1);
    put1("l_subfr", L_subfr); put1("tilt_fac", tilt_fac); put1("has_cn", cn != NULL);
    arrow();
    put1("mem_w0_out", *mem_w0);
    put16("xn", xn, L_subfr);
    if (cn) put16("cn", cn, L_subfr);
    put16("h1", h1, L_subfr);
    line_end();
}

void __real_corr_xh_fx(const Word16 x[], Word16 dn[], const Word16 h[]);
void __wrap_corr_xh_fx(const Word16 x[], Word16 dn[], const Word16 h[])
{
    Word16 x_in[L_SUBFR], h_in[L_SUBFR];
    memcpy(x_in, x, sizeof(x_in));
    memcpy(h_in, h, sizeof(h_in));
    __real_corr_xh_fx(x, dn, h);
    line_begin(CALL_CORR_XH);
    put16("x", x_in, L_SUBFR); put16("h", h_in, L_SUBFR);
    arrow();
    put16("dn", dn, L_SUBFR);
    line_end();
}

void __real_updt_tar_fx(const Word16 *x, Word16 *x2, const Word16 *y, const Word16 gain, const Word16 L);
void __wrap_updt_tar_fx(const Word16 *x, Word16 *x2, const Word16 *y, const Word16 gain, const Word16 L)
{
    Word16 x_in[320], y_in[320];
    int alias = x == x2;
    memcpy(x_in, x, L * sizeof(Word16));
    memcpy(y_in, y, L * sizeof(Word16));
    __real_updt_tar_fx(x, x2, y, gain, L);
    line_begin(CALL_UPDT_TAR);
    put16("x", x_in, L); put16("y", y_in, L);
    put1("gain", gain); put1("l", L); put1("alias", alias);
    arrow();
    put16("x2", x2, L);
    line_end();
}

Word16 __real_Est_tilt2(const Word16 *exc, const Word16 gain_pit, const Word16 *code, const Word32 gain_code, Word16 *voice_fac, const Word16 Q_exc);
Word16 __wrap_Est_tilt2(const Word16 *exc, const Word16 gain_pit, const Word16 *code, const Word32 gain_code, Word16 *voice_fac, const Word16 Q_exc)
{
    Word16 exc_in[L_SUBFR], code_in[L_SUBFR], tilt;
    memcpy(exc_in, exc, sizeof(exc_in));
    memcpy(code_in, code, sizeof(code_in));
    tilt = __real_Est_tilt2(exc, gain_pit, code, gain_code, voice_fac, Q_exc);
    line_begin(CALL_EST_TILT2);
    put16("exc", exc_in, L_SUBFR); put16("code", code_in, L_SUBFR);
    put1("gain_pit", gain_pit); put1("gain_code", gain_code); put1("q_exc", Q_exc);
    arrow();
    put1("voice_fac", *voice_fac); put1("tilt", tilt);
    line_end();
    return tilt;
}

void __real_write_indices_fx(Encoder_State_fx *st_fx, FILE *file, UWord8 *pFrame, Word16 pFrame_size);
void __wrap_write_indices_fx(Encoder_State_fx *st_fx, FILE *file, UWord8 *pFrame, Word16 pFrame_size)
{
    check_frame_limit();
    __real_write_indices_fx(st_fx, file, pFrame, pFrame_size);
}

int main(int argc, char **argv)
{
    if (argc < 8 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run MAX_FRAMES STATE_STRIDE EVS_cod-arguments\n");
        return 2;
    }
    max_frames = atol(argv[2]);
    state_stride = atol(argv[3]);
    argv[3] = argv[0];
    fflush(stdout);
    out_fd = dup(1);
    null_fd = open("/dev/null", O_WRONLY);
    dup2(null_fd, 1);
    reference_encoder_main(argc - 3, argv + 3);
    fflush(stdout);
    return 0;
}
