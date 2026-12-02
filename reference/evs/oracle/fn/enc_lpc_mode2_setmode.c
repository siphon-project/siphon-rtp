/* build-flags: -Wl,--wrap=core_coder_mode_switch */
/* Function-level oracle for lib_enc/setmodeindex.c (SetModeIndex): the reconfiguration decision.
 *
 * core_coder_mode_switch is wrapped at link time to record that it was called and with which
 * arguments instead of running (it is proven by the encoder lockstep and enc_classif_trace); the
 * harness prints those and the Rust side compares them with the decision it takes.
 *
 *   corpus set_mode_index COUNT SEED
 */
#include "harness.h"
#include "prot_fx.h"
#include "cnst_fx.h"
#include "stat_enc_fx.h"

static int switch_calls;
static Word16 switch_bandwidth, switch_shift;
static Word32 switch_bitrate;

void __wrap_core_coder_mode_switch(Encoder_State_fx *st, const Word16 bandwidth_in, const Word32 bitrate, const Word16 shift)
{
    switch_calls++;
    switch_bandwidth = bandwidth_in;
    switch_bitrate = bitrate;
    switch_shift = shift;
}

static const Word32 rates[] = {7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000};

static void case_set_mode_index(void)
{
    static Encoder_State_fx state;
    Encoder_State_fx *st = &state;
    memset(st, 0, sizeof(*st));
    Word32 total_brate = rates[random_range(0, 10)];
    Word16 bwidth = (Word16)random_range(0, 3);
    /* Mostly the same configuration as the last frame, so the unchanged branch is the common one. */
    st->last_total_brate_fx = random_range(0, 3) ? total_brate : rates[random_range(0, 10)];
    st->last_bwidth_fx = random_range(0, 3) ? bwidth : (Word16)random_range(0, 3);
    st->last_codec_mode = random_range(0, 5) == 0 ? MODE1 : MODE2;
    st->rf_mode = (Word16)random_range(0, 1);
    st->rf_mode_last = random_range(0, 5) ? st->rf_mode : (Word16)random_range(0, 1);
    st->bwidth_fx = (Word16)random_range(0, 3);
    Word16 shift = (Word16)random_range(-3, 3);
    put1("total_brate", total_brate); put1("bwidth", bwidth); put1("shift", shift);
    put1("last_total_brate", st->last_total_brate_fx); put1("last_bwidth", st->last_bwidth_fx);
    put1("last_codec_mode", st->last_codec_mode); put1("rf_mode", st->rf_mode);
    put1("rf_mode_last", st->rf_mode_last); put1("state_bwidth", st->bwidth_fx);
    switch_calls = 0;
    SetModeIndex(st, total_brate, bwidth, shift);
    arrow();
    put1("called", switch_calls);
    put1("call_bandwidth", switch_calls ? switch_bandwidth : 0);
    put1("call_bitrate", switch_calls ? switch_bitrate : 0);
    put1("call_shift", switch_calls ? switch_shift : 0);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    const char *function = argv[2];
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(function, "set_mode_index")) case_set_mode_index();
        else { fprintf(stderr, "unknown function %s\n", function); return 2; }
    }
    return 0;
}
