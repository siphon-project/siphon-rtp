/* build-flags: -Wl,--wrap=acelp_core_enc_fx -Wl,--wrap=acelp_core_switch_enc_fx */
/* Captures the calls the encoder makes to the ACELP core (acelp_core_enc_fx) and to the ACELP->HQ
 * switching frame coder (acelp_core_switch_enc_fx), from a real run of the unchanged reference
 * encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`), so the Rust ports are proven
 * on inputs and states the encoder actually produces.
 *
 *   fn_enc_acelp_core_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is `core`, `switch` or `summary` (one short line per call of acelp_core_enc_fx: frame
 * length, coder type, core bit rate, last frame length, last core, bandwidth, for choosing
 * vectors). Every STRIDE-th call is recorded up to MAX_RECORDS records, one
 * line each, `inputs -> outputs` in the format of harness.h: the whole encoder state before (` in.`)
 * and after (` st.`) the call, every input buffer and every output buffer. The encoder's own console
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

#define INP_HIST M
#define INP_LEN (L_FRAME16k + 64)

void __real_acelp_core_enc_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 inp_fx[], const Word16 vad_flag_fx, const Word32 ener_fx, const Word16 pitch[3], const Word16 voicing_fx[3], Word16 A_fx[NB_SUBFR16k*(M+1)], Word16 Aw_fx[NB_SUBFR16k*(M+1)], const Word16 epsP_h_fx[M+1], const Word16 epsP_l_fx[M+1], Word16 lsp_new_fx[M], Word16 lsp_mid_fx[M], Word16 coder_type_fx, const Word16 sharpFlag_fx, Word16 vad_hover_flag_fx, const Word16 gsc_attack_flag_fx, Word32 bwe_exc_extended_fx[], Word16 *voice_factors_fx, Word16 old_syn_12k8_16k_fx[], Word16 pitch_buf_fx[NB_SUBFR16k], Word16 *unbits_fx, const Word16 Q_new, const Word16 shift);
void __wrap_acelp_core_enc_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 inp_fx[], const Word16 vad_flag_fx, const Word32 ener_fx, const Word16 pitch[3], const Word16 voicing_fx[3], Word16 A_fx[NB_SUBFR16k*(M+1)], Word16 Aw_fx[NB_SUBFR16k*(M+1)], const Word16 epsP_h_fx[M+1], const Word16 epsP_l_fx[M+1], Word16 lsp_new_fx[M], Word16 lsp_mid_fx[M], Word16 coder_type_fx, const Word16 sharpFlag_fx, Word16 vad_hover_flag_fx, const Word16 gsc_attack_flag_fx, Word32 bwe_exc_extended_fx[], Word16 *voice_factors_fx, Word16 old_syn_12k8_16k_fx[], Word16 pitch_buf_fx[NB_SUBFR16k], Word16 *unbits_fx, const Word16 Q_new, const Word16 shift)
{
    int record = wanted("core");
    if (!strcmp(capture_function, "summary")) {
        out_begin();
        printf("l_frame=%d coder_type=%d core_brate=%d last_l_frame=%d last_core=%d bwidth=%d last_bwidth=%d dtx=%d sc_vbr=%d\n", (int)st_fx->L_frame_fx, (int)coder_type_fx, (int)st_fx->core_brate_fx, (int)st_fx->last_L_frame_fx, (int)st_fx->last_core_fx, (int)st_fx->bwidth_fx, (int)st_fx->last_bwidth_fx, (int)st_fx->Opt_DTX_ON_fx, (int)st_fx->Opt_SC_VBR_fx);
        out_end();
    }
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put1("mem_is_lpdmem", mem == &st_fx->LPDmem);
        put1("l_frame", st_fx->L_frame_fx);
        put16("inp", inp_fx - INP_HIST, INP_HIST + st_fx->L_frame_fx);
        put1("vad_flag", vad_flag_fx);
        put1("ener", ener_fx);
        put16("pitch", pitch, 3);
        put16("voicing", voicing_fx, 3);
        put16("a", A_fx, NB_SUBFR16k * (M + 1));
        put16("aw", Aw_fx, NB_SUBFR16k * (M + 1));
        put16("epsp_h", epsP_h_fx, M + 1);
        put16("epsp_l", epsP_l_fx, M + 1);
        put16("lsp_new", lsp_new_fx, M);
        put16("lsp_mid", lsp_mid_fx, M);
        put1("coder_type", coder_type_fx);
        put1("sharp", sharpFlag_fx);
        put1("vad_hover", vad_hover_flag_fx);
        put1("attack", gsc_attack_flag_fx);
        put1("unbits", *unbits_fx);
        put1("q_new", Q_new);
        put1("shift", shift);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_acelp_core_enc_fx(st_fx, mem, inp_fx, vad_flag_fx, ener_fx, pitch, voicing_fx, A_fx, Aw_fx, epsP_h_fx, epsP_l_fx, lsp_new_fx, lsp_mid_fx, coder_type_fx, sharpFlag_fx, vad_hover_flag_fx, gsc_attack_flag_fx, bwe_exc_extended_fx, voice_factors_fx, old_syn_12k8_16k_fx, pitch_buf_fx, unbits_fx, Q_new, shift);
    if (record) {
        int subframes = st_fx->L_frame_fx / L_SUBFR;
        arrow();
        put16("a", A_fx, NB_SUBFR16k * (M + 1));
        put16("aw", Aw_fx, NB_SUBFR16k * (M + 1));
        put16("lsp_new", lsp_new_fx, M);
        put16("lsp_mid", lsp_mid_fx, M);
        put32("bwe_exc_extended", bwe_exc_extended_fx, st_fx->Opt_SC_VBR_fx ? 0 : L_FRAME32k);
        put16("voice_factors", voice_factors_fx, subframes);
        put16("old_syn_12k8_16k", old_syn_12k8_16k_fx, st_fx->L_frame_fx);
        put16("pitch_buf", pitch_buf_fx, subframes);
        put1("unbits", *unbits_fx);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_acelp_core_switch_enc_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 inp12k8[], const Word16 inp16k[], const Word16 T_op_orig[2], const Word16 voicing[3], const Word16 A[NB_SUBFR16k*(M+1)], Word16 shift, Word16 Q_new);
void __wrap_acelp_core_switch_enc_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 inp12k8[], const Word16 inp16k[], const Word16 T_op_orig[2], const Word16 voicing[3], const Word16 A[NB_SUBFR16k*(M+1)], Word16 shift, Word16 Q_new)
{
    int record = wanted("switch");
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put1("mem_is_lpdmem", mem == &st_fx->LPDmem);
        put1("l_frame", st_fx->L_frame_fx);
        put16("inp12k8", inp12k8 - INP_HIST, INP_HIST + 2 * L_SUBFR);
        put16("inp16k", inp16k - INP_HIST, INP_HIST + 2 * L_SUBFR);
        put16("t_op", T_op_orig, 2);
        put16("voicing", voicing, 3);
        put16("a", A, NB_SUBFR16k * (M + 1));
        put1("shift", shift);
        put1("q_new", Q_new);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_acelp_core_switch_enc_fx(st_fx, mem, inp12k8, inp16k, T_op_orig, voicing, A, shift, Q_new);
    if (record) {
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
