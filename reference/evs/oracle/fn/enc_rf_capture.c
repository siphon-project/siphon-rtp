/* build-flags: -Wl,--wrap=coder_acelp_rf */
/* Captures the calls the channel-aware encoder makes to coder_acelp_rf (the excitation of the
 * ACELP partial copy) from a real run of the unchanged reference encoder (lib_enc/encoder.c,
 * compiled in as `reference_encoder_main`), so the Rust port is proven on inputs and states the
 * encoder actually produces.
 *
 *   fn_enc_rf_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is `coder_acelp_rf` (every STRIDE-th call is recorded up to MAX_RECORDS records, one
 * line each, `inputs -> outputs` in the format of harness.h, the whole encoder state before
 * (` in.`) and after (` st.`)) or `summary` (one short line per call). The excitation and
 * synthesis buffers the caller passes are recorded with their history. The encoder's own console
 * output is discarded. */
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

/* exc_rf has L_EXC_MEM samples of history in front of it and the frame (plus one) behind it;
 * syn_rf has M samples of history and room for the frame. */
#define EXC_SPAN (L_EXC_MEM + L_FRAME + 1)
#define SYN_SPAN (M + L_FRAME16k + L_FRAME16k / 2)

void __real_coder_acelp_rf(ACELP_config *acelp_cfg_rf, const Word16 coder_type, const Word16 A[], const Word16 Aq[], Word16 speech[], const Word16 voicing[], const Word16 T_op[], Word16 stab_fac, Encoder_State_fx *st, Word16 target_bits, const Word16 rf_frame_type, Word16 *exc_rf, Word16 *syn_rf, Word16 Q_new, Word16 shift);
void __wrap_coder_acelp_rf(ACELP_config *acelp_cfg_rf, const Word16 coder_type, const Word16 A[], const Word16 Aq[], Word16 speech[], const Word16 voicing[], const Word16 T_op[], Word16 stab_fac, Encoder_State_fx *st, Word16 target_bits, const Word16 rf_frame_type, Word16 *exc_rf, Word16 *syn_rf, Word16 Q_new, Word16 shift)
{
    int record = 0;
    if (!strcmp(capture_function, "summary")) {
        out_begin();
        printf("rf_frame_type=%d coder_type=%d l_frame=%d target_bits=%d last_core=%d\n", (int)rf_frame_type, (int)coder_type, (int)st->L_frame_fx, (int)target_bits, (int)st->last_core_fx);
        out_end();
    } else if (!strcmp(capture_function, "coder_acelp_rf")) {
        record = capture_calls % capture_stride == 0 && capture_records < capture_max;
        capture_calls++;
    }
    if (record) {
        BEFORE_START
        put1("cfg_is_state", acelp_cfg_rf == &st->acelp_cfg_rf);
        put1("speech_is_state", speech == st->speech_enc_pe);
        put1("coder_type", coder_type);
        put16("a", A, NB_SUBFR16k * (M + 1));
        put16("aq", Aq, NB_SUBFR * (M + 1));
        put16("voicing", voicing, 3);
        put16("t_op", T_op, 3);
        put1("stab_fac", stab_fac);
        put1("target_bits", target_bits);
        put1("rf_frame_type", rf_frame_type);
        put16("exc", exc_rf - L_EXC_MEM, EXC_SPAN);
        put16("syn", syn_rf - M, SYN_SPAN);
        put1("q_new", Q_new);
        put1("shift", shift);
        rd_record_cldfb(st);
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_coder_acelp_rf(acelp_cfg_rf, coder_type, A, Aq, speech, voicing, T_op, stab_fac, st, target_bits, rf_frame_type, exc_rf, syn_rf, Q_new, shift);
    if (record) {
        arrow();
        put16("exc", exc_rf - L_EXC_MEM, EXC_SPAN);
        put16("syn", syn_rf - M, SYN_SPAN);
        rd_record_cldfb(st);
        rd_dump_EncoderState(" st.", st);
        end_line();
        out_end();
        if (++capture_records >= capture_max) { fflush(stdout); exit(0); }
    }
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
