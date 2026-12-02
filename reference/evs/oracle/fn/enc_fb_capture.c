/* build-flags: -Wl,--wrap=fb_tbe_enc_fx */
/* Captures the calls the encoder makes to fb_tbe_enc_fx from a real run of the unchanged reference
 * encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`), so the Rust port is proven on
 * inputs and states the encoder actually produces.
 *
 *   fn_enc_fb_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is `fb` (every STRIDE-th call) or `fb_scaled`: every call is recorded after its two input
 * vectors were rescaled by a pseudo-random power of two (new_input down by 0..13 bits or to
 * silence, fb_exc down by 0..9 bits, and a few frames with an excitation of a single sample), which
 * sweeps the gain index over 0..15, the silent-input exponent and the zero-energy excitation, none of
 * (some of the silent frames after a reset of the band-pass and energy memories, so the ratio underflows), none of which the conformance inputs reach on their own. The scaled vectors are recorded as the inputs.
 * One line per record, `inputs -> outputs` in the format of harness.h: the whole encoder state before
 * (` in.`) and after (` st.`) the call and every input vector. The encoder's own console output is
 * discarded. */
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

void __real_fb_tbe_enc_fx(Encoder_State_fx *st, const Word16 new_input[], const Word16 fb_exc[], Word16 Q_fb_exc);
void __wrap_fb_tbe_enc_fx(Encoder_State_fx *st, const Word16 new_input[], const Word16 fb_exc[], Word16 Q_fb_exc)
{
    int scaled = !strcmp(capture_function, "fb_scaled");
    int record = (scaled || capture_calls % capture_stride == 0) && capture_records < capture_max;
    Word16 input[L_FRAME48k], excitation[L_FRAME16k];
    char *before_text = NULL;
    size_t before_length = 0;
    capture_calls++;
    if (!record) {
        __real_fb_tbe_enc_fx(st, new_input, fb_exc, Q_fb_exc);
        return;
    }
    memcpy(input, new_input, sizeof(input));
    memcpy(excitation, fb_exc, sizeof(excitation));
    if (scaled) {
        unsigned pick = (unsigned)capture_calls * 2654435761u;
        pick ^= pick >> 15; pick *= 2246822519u; pick ^= pick >> 13;
        int input_shift = (int)((pick >> 8) % 15);      /* 14: silence */
        int excitation_shift = (int)((pick >> 16) % 11); /* 10: a single sample */
        if (input_shift >= 12 && input_shift != 14) excitation_shift = 0; /* a near-silent input against a loud excitation */
        for (int i = 0; i < L_FRAME48k; i++) input[i] = input_shift == 14 ? 0 : (Word16)(input[i] >> input_shift);
        if (excitation_shift == 10) {
            for (int i = 1; i < L_FRAME16k; i++) excitation[i] = 0;
        } else {
            for (int i = 0; i < L_FRAME16k; i++) excitation[i] = (Word16)(excitation[i] >> excitation_shift);
        }
        if (input_shift >= 12) {
            /* near-silence after a reset of the band-pass and energy memories: the ratio underflows */
            memset(st->elliptic_bpf_2_48k_mem_fx, 0, sizeof(st->elliptic_bpf_2_48k_mem_fx));
            memset(st->old_input_fhb_fx, 0, sizeof(st->old_input_fhb_fx));
            st->prev_fb_energy_fx = 0;
            Q_fb_exc = 8 + (Word16)((pick >> 4) % 9); /* a coarse excitation scale: the ratio falls below one */
        }
        if ((pick >> 24) % 7 == 0) {
            /* an input of half the amplitude, unscaled otherwise */
            for (int i = 0; i < L_FRAME48k; i++) input[i] = (Word16)(new_input[i] / 2);
        }
    }
    {
        FILE *before_saved = stdout;
        FILE *before_memory = open_memstream(&before_text, &before_length);
        fflush(stdout);
        stdout = before_memory;
        rd_record_cldfb(st);
        put16("input", input, L_FRAME48k);
        put16("fb_exc", excitation, L_FRAME16k);
        put1("q_fb_exc", Q_fb_exc);
        rd_dump_EncoderState(" in.", st);
        fflush(stdout);
        fclose(before_memory);
        stdout = before_saved;
    }
    __real_fb_tbe_enc_fx(st, input, excitation, Q_fb_exc);
    out_begin();
    fputs(before_text, stdout);
    free(before_text);
    arrow();
    rd_record_cldfb(st);
    rd_dump_EncoderState(" st.", st);
    end_line();
    out_end();
    if (++capture_records >= capture_max) { fflush(stdout); exit(0); }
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
