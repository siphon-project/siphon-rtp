/* build-flags: -Wl,--wrap=init_encoder_fx -Wl,--wrap=pre_proc_fx -Wl,--wrap=acelp_core_enc_fx -Wl,--wrap=hq_core_enc_fx -Wl,--wrap=enc_acelp_tcx_main -Wl,--wrap=encod_amr_wb_fx -Wl,--wrap=write_indices_fx */
/* Lockstep driver for the encoder: runs the reference encoder (lib_enc/encoder.c, compiled in as
 * `reference_encoder_main`, unchanged) over a vector and dumps the whole Encoder_State_fx at chosen
 * stages of every frame, for the Rust port to be compared against field by field
 * (tests/evs_fn_oracle/lockstep.rs finds the first diverging field and frame).
 *
 *   fn_enc_lockstep run STAGES MAX_FRAMES <EVS_cod arguments>
 *
 * STAGES is a list of numbers (or `all`): 0 after init_encoder_fx (frame -1), 1 after pre_proc_fx,
 * 4 on entry to pre_proc_fx (the frame's input copied and high-pass filtered), 2 after the core encoding (acelp_core_enc_fx, hq_core_enc_fx, enc_acelp_tcx_main or, in AMR-WB IO
 * mode, encod_amr_wb_fx), 3 at the end of the frame, on entry to write_indices_fx (the list of
 * indices still holds the frame). The hooks are link-time wraps (the --wrap flags above) around the
 * reference's own calls, generated from its prototypes (build/enc_lockstep_wrappers.h).
 *
 * One line per dump, ` stage=N frame=N -> st.<field>=...`, in the format of enc_state_dump.h. The
 * encoder's own console output is discarded; the run stops after MAX_FRAMES frames.
 */
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static int lockstep_stages[5];
static long lockstep_max_frames;
static int lockstep_stdout = -1;
static int lockstep_null = -1;

static int stage_number(const char *stage)
{
    return !strcmp(stage, "init") ? 0 : !strcmp(stage, "pre_proc") ? 1 : !strcmp(stage, "core") ? 2
         : !strcmp(stage, "end") ? 3 : 4;
}

static void lockstep_dump(const char *stage, Encoder_State_fx *st)
{
    int number = stage_number(stage);
    long frame_number = number == 0 ? -1 : frame;
    if (number > 0 && frame >= lockstep_max_frames) {
        fflush(stdout);
        exit(0);
    }
    if (!lockstep_stages[number]) return;
    fflush(stdout);
    dup2(lockstep_stdout, 1);
    rd_record_cldfb(st);
    printf(" stage=%d frame=%ld ->", number, frame_number);
    rd_dump_EncoderState(" st.", st);
    printf("\n");
    fflush(stdout);
    dup2(lockstep_null, 1);
}

#include "enc_lockstep_wrappers.h"

int main(int argc, char **argv)
{
    char *list;
    if (argc < 8 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run STAGES MAX_FRAMES EVS_cod-arguments\n");
        return 2;
    }
    list = argv[2];
    if (!strcmp(list, "all")) for (int i = 0; i < 5; i++) lockstep_stages[i] = 1;
    else for (char *p = list; *p; p++) if (*p >= '0' && *p <= '4') lockstep_stages[*p - '0'] = 1;
    lockstep_max_frames = atol(argv[3]);
    argv[3] = argv[0];
    fflush(stdout);
    lockstep_stdout = dup(1);
    lockstep_null = open("/dev/null", O_WRONLY);
    dup2(lockstep_null, 1);
    reference_encoder_main(argc - 3, argv + 3);
    return 0;
}
