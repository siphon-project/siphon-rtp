/* Whole-state oracle for lib_enc/init_enc_fx.c (init_encoder_fx).
 *
 *   fn_enc_init run FILLED PATTERN <EVS_cod arguments>
 *
 * Builds the encoder state the way lib_enc/encoder.c does: a calloc'ed Encoder_State_fx, the
 * command line parsed by the reference's own io_ini_enc_fx (so the configuration is the reference's,
 * not a re-implementation), input_frame_fx and ind_list_fx set, then init_encoder_fx. FILLED = 1
 * first fills every integer field the harness does not set itself with a deterministic pattern
 * (so a field init does not write, or one it reads before writing, shows up as a difference).
 *
 * One line: the state before init_encoder_fx (`in.`), an arrow, the state after it (`st.`), each as
 * the generated whole-state dump of enc_state_dump.h prints it. */
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

long frame = 0; /* the reference's frame counter (encoder.c), which lib_enc reads in debug output */

int main(int argc, char **argv)
{
    if (argc < 8 || strcmp(argv[1], "run")) { fprintf(stderr, "usage: run FILLED PATTERN EVS_cod-arguments\n"); return 2; }
    int filled = atoi(argv[2]);
    unsigned int pattern = (unsigned int)strtoul(argv[3], NULL, 10);
    argv[3] = argv[0];
    char **io_argv = argv + 3;
    int io_argc = argc - 3;

    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    static Indice_fx ind_list[MAX_NUM_INDICES];
    st->ind_list_fx = ind_list;
    if (filled) {
        rd_pattern_state = pattern;
        rd_fill_EncoderState(st);
    }

    /* io_ini_enc_fx and init_encoder_fx print; keep stdout for the dump. */
    fflush(stdout);
    int saved = dup(1);
    int null = open("/dev/null", O_WRONLY);
    dup2(null, 1);

    FILE *f_input, *f_stream, *f_rate = NULL, *f_bwidth = NULL, *f_rf = NULL;
    Word16 quiet, no_delay_comp;
    io_ini_enc_fx(io_argc, io_argv, &f_input, &f_stream, &f_rate, &f_bwidth, &f_rf, &quiet, &no_delay_comp, st);
    st->input_frame_fx = extract_l(Mult_32_16(st->input_Fs_fx, 0x0290));
    st->ind_list_fx = ind_list;
    fflush(stdout);
    dup2(saved, 1);

    put1("filled", filled);
    put1("pattern", pattern);
    rd_dump_EncoderState(" in.", st);

    fflush(stdout);
    dup2(null, 1);
    init_encoder_fx(st);
    rd_record_cldfb(st);
    fflush(stdout);
    dup2(saved, 1);
    arrow();
    rd_dump_EncoderState(" st.", st);
    end_line();
    return 0;
}
