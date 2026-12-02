/* build-flags: -Wl,--wrap=swb_bwe_enc_fx -Wl,--wrap=swb_bwe_enc_lr_fx -Wl,--wrap=hq_lr_enc_fx -Wl,--wrap=peak_avrg_ratio_fx */
/* Captures the calls the encoder makes to the SWB bandwidth extension (swb_bwe_enc_fx), to the HQ
 * low rate encoder (hq_lr_enc_fx, which calls peak_avrg_ratio_fx, spt_shorten_domain_set_fx and
 * swb_bwe_enc_lr_fx) from a real run of the unchanged reference encoder (lib_enc/encoder.c, compiled
 * in as `reference_encoder_main`), so the Rust ports are proven on inputs and states the encoder
 * actually produces.
 *
 *   fn_enc_swb_bwe_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is `bwe` (swb_bwe_enc_fx), `bwe_transient` / `bwe_fb` (the calls that took the transient
 * branch / the FB extension), `lr` (swb_bwe_enc_lr_fx, every call), `lr_harmonic` / `lr_normal` (the
 * calls of that class), `hq` (hq_lr_enc_fx) or `hq_normal` / `hq_harmonic` / `hq_transient` /
 * `hq_swb` (the SWB frames at 13.2 / 16.4 kbit/s of that class) and `pavg` (peak_avrg_ratio_fx).
 * Every STRIDE-th call is recorded up to MAX_RECORDS records, one line each, `inputs -> outputs` in
 * the format of harness.h: the whole encoder state before (` in.`) and after (` st.`) the call,
 * every input buffer and every output buffer. The encoder's own console output is discarded. */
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

void __real_swb_bwe_enc_fx(Encoder_State_fx *st_fx, Word16 *old_input_12k8_fx, Word16 *old_input_16k_fx, const Word16 *old_syn_12k8_16k_fx, const Word16 *new_swb_speech_fx, Word16 *shb_speech_fx, const Word16 coder_type, Word16 Q_shb_speech, Word16 Q_slb_speech);
void __wrap_swb_bwe_enc_fx(Encoder_State_fx *st_fx, Word16 *old_input_12k8_fx, Word16 *old_input_16k_fx, const Word16 *old_syn_12k8_16k_fx, const Word16 *new_swb_speech_fx, Word16 *shb_speech_fx, const Word16 coder_type, Word16 Q_shb_speech, Word16 Q_slb_speech)
{
    int conditional = (!strcmp(capture_function, "bwe_transient") || !strcmp(capture_function, "bwe_fb")) && capture_records < capture_max;
    int record = wanted(!strcmp(capture_function, "bwe")) || conditional;
    int frame = st_fx->extl_fx == FB_BWE ? L_FRAME48k : L_FRAME32k;
    char *before_text = NULL;
    size_t before_length = 0;
    int transient_bit = 0;
    if (record) {
        FILE *before_saved = stdout;
        FILE *before_memory = open_memstream(&before_text, &before_length);
        fflush(stdout);
        stdout = before_memory;
        rd_record_cldfb(st_fx);
        put1("coder_type", coder_type);
        put1("q_shb_speech", Q_shb_speech);
        put1("q_slb_speech", Q_slb_speech);
        put16("old_input_12k8", old_input_12k8_fx, L_INP_12k8);
        put16("old_input_16k", old_input_16k_fx, L_INP);
        put16("old_syn", old_syn_12k8_16k_fx, L_FRAME16k);
        put16("new_swb_speech", new_swb_speech_fx, frame);
        put16("shb_speech", shb_speech_fx, L_FRAME16k);
        rd_dump_EncoderState(" in.", st_fx);
        fflush(stdout);
        fclose(before_memory);
        stdout = before_saved;
    }
    __real_swb_bwe_enc_fx(st_fx, old_input_12k8_fx, old_input_16k_fx, old_syn_12k8_16k_fx, new_swb_speech_fx, shb_speech_fx, coder_type, Q_shb_speech, Q_slb_speech);
    if (record) {
        /* the transient class (1) is the last class pushed into the SWB class index */
        transient_bit = st_fx->prev_mode_fx == 1;
        if ((!strcmp(capture_function, "bwe_transient") && !transient_bit) || (!strcmp(capture_function, "bwe_fb") && st_fx->extl_fx != FB_BWE)) { free(before_text); return; }
        out_begin();
        fputs(before_text, stdout);
        free(before_text);
        arrow();
        put16("old_input_12k8", old_input_12k8_fx, L_INP_12k8);
        put16("old_input_16k", old_input_16k_fx, L_INP);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_swb_bwe_enc_lr_fx(Encoder_State_fx *st_fx, const Word32 L_m_core[], Word16 QsL, const Word32 L_m_orig[], Word32 L_m[], const Word32 L_total_brate, Word16 BANDS_fx, Word16 *band_start_fx, Word16 *band_end_fx, Word32 *L_band_energy, Word16 Qbe, Word16 *p2a_flags_fx, const Word16 hqswb_clas_fx, Word16 lowlength_fx, Word16 highlength_fx, Word16 *prev_frm_index_fx, const Word16 har_bands_fx, Word16 *prev_frm_hfe2, Word16 *prev_stab_hfe2, const Word16 band_width_fx[], const Word32 L_y2_ni[], Word16 *ni_seed_fx);
void __wrap_swb_bwe_enc_lr_fx(Encoder_State_fx *st_fx, const Word32 L_m_core[], Word16 QsL, const Word32 L_m_orig[], Word32 L_m[], const Word32 L_total_brate, Word16 BANDS_fx, Word16 *band_start_fx, Word16 *band_end_fx, Word32 *L_band_energy, Word16 Qbe, Word16 *p2a_flags_fx, const Word16 hqswb_clas_fx, Word16 lowlength_fx, Word16 highlength_fx, Word16 *prev_frm_index_fx, const Word16 har_bands_fx, Word16 *prev_frm_hfe2, Word16 *prev_stab_hfe2, const Word16 band_width_fx[], const Word32 L_y2_ni[], Word16 *ni_seed_fx)
{
    int record = wanted(!strcmp(capture_function, "lr") || (!strcmp(capture_function, "lr_harmonic") && hqswb_clas_fx == HQ_HARMONIC) || (!strcmp(capture_function, "lr_normal") && hqswb_clas_fx == HQ_NORMAL));
    char *before_text = NULL;
    size_t before_length = 0;
    if (record) {
        FILE *before_saved = stdout;
        FILE *before_memory = open_memstream(&before_text, &before_length);
        fflush(stdout);
        stdout = before_memory;
        rd_record_cldfb(st_fx);
        put32("l_m_core", L_m_core, L_FRAME32k);
        put1("qsl", QsL);
        put32("l_m_orig", L_m_orig, L_FRAME32k);
        put32("l_m", L_m, L_FRAME32k);
        put1("l_total_brate", L_total_brate);
        put1("bands", BANDS_fx);
        put16("band_start", band_start_fx, BANDS_MAX);
        put16("band_end", band_end_fx, BANDS_MAX);
        put32("l_band_energy", L_band_energy, BANDS_MAX);
        put1("qbe", Qbe);
        put16("p2a_flags", p2a_flags_fx, BANDS_MAX);
        put1("hqswb_clas", hqswb_clas_fx);
        put1("lowlength", lowlength_fx);
        put1("highlength", highlength_fx);
        put1("har_bands", har_bands_fx);
        put16("band_width", band_width_fx, BANDS_MAX);
        put32("l_y2_ni", L_y2_ni, L_FRAME32k);
        put1("ni_seed", *ni_seed_fx);
        rd_dump_EncoderState(" in.", st_fx);
        fflush(stdout);
        fclose(before_memory);
        stdout = before_saved;
    }
    __real_swb_bwe_enc_lr_fx(st_fx, L_m_core, QsL, L_m_orig, L_m, L_total_brate, BANDS_fx, band_start_fx, band_end_fx, L_band_energy, Qbe, p2a_flags_fx, hqswb_clas_fx, lowlength_fx, highlength_fx, prev_frm_index_fx, har_bands_fx, prev_frm_hfe2, prev_stab_hfe2, band_width_fx, L_y2_ni, ni_seed_fx);
    if (record) {
        out_begin();
        fputs(before_text, stdout);
        free(before_text);
        arrow();
        put32("l_m", L_m, L_FRAME32k);
        put1("ni_seed", *ni_seed_fx);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

void __real_hq_lr_enc_fx(Encoder_State_fx *st_fx, Word32 L_t_audio[], const Word16 inner_frame_fx, Word16 *num_bits_fx, const Word16 is_transient_fx);
void __wrap_hq_lr_enc_fx(Encoder_State_fx *st_fx, Word32 L_t_audio[], const Word16 inner_frame_fx, Word16 *num_bits_fx, const Word16 is_transient_fx)
{
    int swb_low_rate = st_fx->bwidth_fx == SWB && (st_fx->core_brate_fx == HQ_16k40 || st_fx->core_brate_fx == HQ_13k20);
    int conditional = starts("hq_") && capture_records < capture_max;
    int record = wanted(!strcmp(capture_function, "hq")) || conditional;
    char *before_text = NULL;
    size_t before_length = 0;
    if (record) {
        FILE *before_saved = stdout;
        FILE *before_memory = open_memstream(&before_text, &before_length);
        fflush(stdout);
        stdout = before_memory;
        rd_record_cldfb(st_fx);
        put32("l_t_audio", L_t_audio, inner_frame_fx);
        put1("inner_frame", inner_frame_fx);
        put1("num_bits", *num_bits_fx);
        put1("is_transient", is_transient_fx);
        rd_dump_EncoderState(" in.", st_fx);
        fflush(stdout);
        fclose(before_memory);
        stdout = before_saved;
    }
    __real_hq_lr_enc_fx(st_fx, L_t_audio, inner_frame_fx, num_bits_fx, is_transient_fx);
    if (record) {
        int keep = 1;
        Word16 clas = st_fx->prev_hqswb_clas_fx;
        if (conditional) {
            keep = swb_low_rate && ((!strcmp(capture_function, "hq_swb")) || (!strcmp(capture_function, "hq_normal") && clas == HQ_NORMAL && !is_transient_fx) || (!strcmp(capture_function, "hq_harmonic") && clas == HQ_HARMONIC) || (!strcmp(capture_function, "hq_transient") && is_transient_fx));
        }
        if (!keep) { free(before_text); return; }
        out_begin();
        fputs(before_text, stdout);
        free(before_text);
        arrow();
        put32("l_t_audio", L_t_audio, inner_frame_fx);
        put1("num_bits", *num_bits_fx);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

Word16 __real_peak_avrg_ratio_fx(const Word32 total_brate, const Word32 *input_hi_fx, const Word16 length, Word16 *mode_count, Word16 *mode_count1, Word16 Q_coeff);
Word16 __wrap_peak_avrg_ratio_fx(const Word32 total_brate, const Word32 *input_hi_fx, const Word16 length, Word16 *mode_count, Word16 *mode_count1, Word16 Q_coeff)
{
    int record = wanted(!strcmp(capture_function, "pavg"));
    Word16 result;
    if (record) {
        out_begin();
        put1("total_brate", total_brate);
        put32("input", input_hi_fx, L_FRAME32k);
        put1("length", length);
        put1("mode_count", *mode_count);
        put1("mode_count1", *mode_count1);
        put1("q_coeff", Q_coeff);
    }
    result = __real_peak_avrg_ratio_fx(total_brate, input_hi_fx, length, mode_count, mode_count1, Q_coeff);
    if (record) {
        arrow();
        put1("result", result);
        put1("mode_count", *mode_count);
        put1("mode_count1", *mode_count1);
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
