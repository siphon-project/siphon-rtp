/* build-flags: -Wl,--wrap=lsf_enc_fx -Wl,--wrap=write_indices_fx */
/* Capture of the calls the encoder makes to lsf_enc_fx (the frame-end LSF quantiser with its CNG, LVQ,
 * BC-TCVQ and mid-frame parts, the FEC estimate and the interpolation to A(z)), from a real run of the
 * unchanged reference encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`), so the
 * Rust port is proven on inputs the encoder produces. The whole encoder state is printed before the
 * call (`in.`) and, after it, only the fields that changed (`st.`).
 *
 *   fn_enc_lsf_capture run MAX_FRAMES STATE_STRIDE <EVS_cod arguments>
 *
 * One line per printed call, `call=1 <inputs> -> <outputs>`. Every STATE_STRIDE-th call is printed,
 * and always the rare ones: SID frames, the first ACELP frames after an HQ frame, calls that force the
 * safety-net or follow a rate switch. The run stops after MAX_FRAMES frames. */
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main


static long max_frames;
static long state_stride = 1;
static int out_fd = -1, null_fd = -1;
static long state_calls[4];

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


#define CALL_LSF_ENC 1

void __real_lsf_enc_fx(Encoder_State_fx *st_fx, const Word16 L_frame, const Word16 coder_type, Word16 *lsf_new, Word16 *lsp_new, Word16 *lsp_mid, Word16 *Aq, Word16 *stab_fac, const Word16 Nb_ACELP_frames, const Word16 Q_new);
void __wrap_lsf_enc_fx(Encoder_State_fx *st_fx, const Word16 L_frame, const Word16 coder_type, Word16 *lsf_new, Word16 *lsp_new, Word16 *lsp_mid, Word16 *Aq, Word16 *stab_fac, const Word16 Nb_ACELP_frames, const Word16 Q_new)
{
    int sid = st_fx->core_brate_fx == SID_2k40;
    /* The conformance inputs seldom raise rate_switching_reset (a switch from another core with a
     * changed LSP set), so every seventeenth quantization is run with it raised, as a switch would
     * leave it: lsf_old / lsp_old are replaced by the new vectors before the interpolation. */
    if (!sid && state_calls[CALL_LSF_ENC] % 17 == 8) st_fx->rate_switching_reset = 1;
    int rare = sid || Nb_ACELP_frames < 3 || st_fx->next_force_safety_net_fx == 1 || st_fx->rate_switching_reset
        || (st_fx->last_core_fx == HQ_CORE && st_fx->core_fx == ACELP_CORE) || st_fx->last_L_frame_fx != st_fx->L_frame_fx;
    int wanted = state_call_wanted(CALL_LSF_ENC, rare);
    Word16 lsp_new_in[M], lsp_mid_in[M];
    char *before = NULL, *after;
    memcpy(lsp_new_in, lsp_new, sizeof(lsp_new_in));
    if (lsp_mid) memcpy(lsp_mid_in, lsp_mid, sizeof(lsp_mid_in));
    if (wanted) before = dump_to_string(st_fx, "in.");
    /* The MODE2 form of lsf_end_enc_fx (indices handed back in arrays instead of pushed to the
     * bitstream) is only reached from the TCX LPC path, which a frame of this encoder never takes
     * here; run it on the same inputs with copies of the quantiser memories so the state is left
     * alone, and print what it returns (`m2_*`). */
    int experiment = wanted && !sid && st_fx->nelp_mode_fx == 0 && st_fx->ppp_mode_fx == 0;
    Word16 m2_lsf[M], m2_qlsf[M], m2_mem_ar[M], m2_mem_ma[M], m2_streaklimit = 0, m2_pstreaklen = 0;
    Word16 m2_lpc_param[12], m2_bits[12], m2_no_indices = 0, m2_force = 0, m2_bits_in = 0, m2_coder_type = coder_type;
    if (experiment) {
        Word32 int_fs = L_frame == L_FRAME ? INT_FS_FX : INT_FS_16k_FX;
        memset(m2_lpc_param, 0, sizeof(m2_lpc_param));
        memset(m2_bits, 0, sizeof(m2_bits));
        lsp2lsf_fx(lsp_new, m2_lsf, M, int_fs);
        memcpy(m2_mem_ar, st_fx->mem_AR_fx, sizeof(m2_mem_ar));
        memcpy(m2_mem_ma, st_fx->mem_MA_fx, sizeof(m2_mem_ma));
        m2_streaklimit = st_fx->streaklimit_fx;
        m2_pstreaklen = st_fx->pstreaklen_fx;
        /* the LPC path of the TCX frames quantises VOICED at 16 kHz as VOICED, not as GENERIC with the
         * raw coder type VOICED */
        if (L_frame == L_FRAME16k && coder_type == GENERIC && st_fx->coder_type_raw_fx == VOICED) m2_coder_type = VOICED;
        m2_force = (state_calls[CALL_LSF_ENC] % 3 == 0);
        /* the TCX LPC path always quantises with ENDLSF_NBITS; a lattice index of more than two words
         * (more bits) is not returned by the MODE2 form, which leaves the third word of its local
         * `indice` unset for the de-quantiser */
        m2_bits_in = ENDLSF_NBITS;
        lsf_end_enc_fx(st_fx, m2_lsf, m2_qlsf, m2_mem_ar, m2_mem_ma, m2_bits_in, m2_coder_type, st_fx->bwidth_fx, st_fx->Bin_E_fx,
                       Q_new + QSCALE - 2, int_fs, st_fx->core_brate_fx, &m2_streaklimit, &m2_pstreaklen, m2_force, 0, 1,
                       m2_lpc_param, &m2_no_indices, m2_bits, st_fx->coder_type_raw_fx);
    }
    __real_lsf_enc_fx(st_fx, L_frame, coder_type, lsf_new, lsp_new, lsp_mid, Aq, stab_fac, Nb_ACELP_frames, Q_new);
    if (!wanted) return;
    after = dump_to_string(st_fx, "st.");
    line_begin(CALL_LSF_ENC);
    put1("l_frame", L_frame); put1("coder_type", coder_type);
    put1("nb_acelp_frames", Nb_ACELP_frames); put1("q_new", Q_new);
    put16("lsp_new", lsp_new_in, M);
    put1("has_mid", lsp_mid != NULL);
    put1("experiment", experiment);
    if (experiment) {
        put16("m2_lsf", m2_lsf, M); put1("m2_coder_type", m2_coder_type); put1("m2_force", m2_force); put1("m2_bits_in", m2_bits_in);
    }
    if (lsp_mid) put16("lsp_mid", lsp_mid_in, M);
    fputs(before, stdout);
    arrow();
    if (experiment) {
        put16("m2_qlsf", m2_qlsf, M); put16("m2_lpc_param", m2_lpc_param, 12); put1("m2_no_indices", m2_no_indices);
        put16("m2_bits", m2_bits, 12); put16("m2_mem_ar", m2_mem_ar, M); put16("m2_mem_ma", m2_mem_ma, M);
        put1("m2_streaklimit", m2_streaklimit); put1("m2_pstreaklen", m2_pstreaklen);
    }
    put16("lsf_new_out", lsf_new, M); put16("lsp_new_out", lsp_new, M);
    if (lsp_mid) put16("lsp_mid_out", lsp_mid, M);
    if (Aq) put16("aq", Aq, (L_frame / L_SUBFR) * (M + 1));
    print_changed(before, after);
    line_end();
    free(before); free(after);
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
