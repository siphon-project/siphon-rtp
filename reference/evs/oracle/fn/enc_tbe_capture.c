/* build-flags: -Wl,--wrap=wb_tbe_enc_fx -Wl,--wrap=swb_tbe_enc_fx -Wl,--wrap=swb_pre_proc_fx */
/* Captures the calls the encoder makes to the TBE coders (wb_tbe_enc_fx, swb_tbe_enc_fx) and to the
 * SWB pre-processing (swb_pre_proc_fx) from a real run of the unchanged reference encoder
 * (lib_enc/encoder.c, compiled in as `reference_encoder_main`), so the Rust ports are proven on
 * inputs and states the encoder actually produces.
 *
 *   fn_enc_tbe_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is `wb`, `swb` or `pre`. Every STRIDE-th call is recorded up to MAX_RECORDS records, one
 * line each, `inputs -> outputs` in the format of harness.h: the whole encoder state before (` in.`)
 * and after (` st.`) the call, every input buffer and every output buffer. An output buffer the
 * function may leave unwritten is filled with 0x5a5a before the call, so the record shows what the
 * reference wrote. The encoder's own console output is discarded. */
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

#define SENTINEL ((Word16)0x5a5a)

void __real_wb_tbe_enc_fx(Encoder_State_fx *st_fx, const Word16 coder_type, const Word16 *hb_speech, const Word32 *bwe_exc_extended, const Word16 Q_new, const Word16 voice_factors[], const Word16 pitch_buf[], const Word16 voicing_fx[]);
void __wrap_wb_tbe_enc_fx(Encoder_State_fx *st_fx, const Word16 coder_type, const Word16 *hb_speech, const Word32 *bwe_exc_extended, const Word16 Q_new, const Word16 voice_factors[], const Word16 pitch_buf[], const Word16 voicing_fx[])
{
    int record = wanted("wb");
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put1("coder_type", coder_type);
        put16("hb_speech", hb_speech, L_FRAME16k / 4);
        put32("bwe_exc_extended", bwe_exc_extended, L_FRAME32k);
        put1("q_new", Q_new);
        put16("voice_factors", voice_factors, NB_SUBFR16k);
        put16("pitch_buf", pitch_buf, NB_SUBFR);
        put16("voicing", voicing_fx, 3);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_wb_tbe_enc_fx(st_fx, coder_type, hb_speech, bwe_exc_extended, Q_new, voice_factors, pitch_buf, voicing_fx);
    if (record) {
        arrow();
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_swb_tbe_enc_fx(Encoder_State_fx *st_fx, const Word16 coder_type_fx, Word16 *shb_speech_fx, Word32 *bwe_exc_extended, const Word16 voice_factors_fx[], Word16 *White_exc16k_fx, Word16 *Q_white_exc, Word16 Q_new, Word16 Q_shb, Word16 *voicing, const Word16 pitch_buf[]);
void __wrap_swb_tbe_enc_fx(Encoder_State_fx *st_fx, const Word16 coder_type_fx, Word16 *shb_speech_fx, Word32 *bwe_exc_extended, const Word16 voice_factors_fx[], Word16 *White_exc16k_fx, Word16 *Q_white_exc, Word16 Q_new, Word16 Q_shb, Word16 *voicing, const Word16 pitch_buf[])
{
    int record = wanted("swb");
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put1("coder_type", coder_type_fx);
        put16("shb_speech", shb_speech_fx, L_FRAME16k);
        put32("bwe_exc_extended", bwe_exc_extended, L_FRAME32k);
        put16("voice_factors", voice_factors_fx, NB_SUBFR16k);
        put1("q_new", Q_new);
        put1("q_shb", Q_shb);
        put16("voicing", voicing, 3);
        put16("pitch_buf", pitch_buf, NB_SUBFR);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
        for (int i = 0; i < L_FRAME16k; i++) White_exc16k_fx[i] = SENTINEL;
        *Q_white_exc = SENTINEL;
    }
    __real_swb_tbe_enc_fx(st_fx, coder_type_fx, shb_speech_fx, bwe_exc_extended, voice_factors_fx, White_exc16k_fx, Q_white_exc, Q_new, Q_shb, voicing, pitch_buf);
    if (record) {
        arrow();
        put16("white_exc16k", White_exc16k_fx, L_FRAME16k);
        put1("q_white_exc", *Q_white_exc);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_swb_pre_proc_fx(Encoder_State_fx *st_fx, const Word16 *input_fx, Word16 *new_swb_speech_fx, Word16 *shb_speech_fx, Word16 *Q_shb_spch, Word32 realBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word32 imagBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], const CLDFB_SCALE_FACTOR *cldfbScale);
void __wrap_swb_pre_proc_fx(Encoder_State_fx *st_fx, const Word16 *input_fx, Word16 *new_swb_speech_fx, Word16 *shb_speech_fx, Word16 *Q_shb_spch, Word32 realBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word32 imagBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], const CLDFB_SCALE_FACTOR *cldfbScale)
{
    int record = wanted("pre");
    int frame = st_fx->input_Fs_fx >= 48000 ? L_FRAME48k : L_FRAME32k;
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put16("input", input_fx, frame);
        put32("real", &realBuffer[0][0], CLDFB_NO_COL_MAX * CLDFB_NO_CHANNELS_MAX);
        put32("imag", &imagBuffer[0][0], CLDFB_NO_COL_MAX * CLDFB_NO_CHANNELS_MAX);
        put1("lb_scale", cldfbScale->lb_scale);
        put1("lb_scale16", cldfbScale->lb_scale16);
        put1("ov_lb_scale", cldfbScale->ov_lb_scale);
        put1("hb_scale", cldfbScale->hb_scale);
        put1("ov_hb_scale", cldfbScale->ov_hb_scale);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
        for (int i = 0; i < L_FRAME48k; i++) new_swb_speech_fx[i] = SENTINEL;
        for (int i = 0; i < L_FRAME16k; i++) shb_speech_fx[i] = SENTINEL;
        *Q_shb_spch = SENTINEL;
    }
    __real_swb_pre_proc_fx(st_fx, input_fx, new_swb_speech_fx, shb_speech_fx, Q_shb_spch, realBuffer, imagBuffer, cldfbScale);
    if (record) {
        arrow();
        put16("new_swb_speech", new_swb_speech_fx, L_FRAME48k);
        put16("shb_speech", shb_speech_fx, L_FRAME16k);
        put1("q_shb_spch", *Q_shb_spch);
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
