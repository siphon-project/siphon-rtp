/* Function-level oracle for the static helpers of lib_enc/swb_bwe_enc_fx.c that wb_bwe_enc_fx runs
 * (and the SWB / HQ generic branches they carry): WB_BWE_fenv_q_fx, FD_BWE_class_fx,
 * calculate_Tonality_fx and energy_control_fx (with get_normalize_spec_fx). The reference file is
 * included so its static functions can be called. */
#include "harness.h"
#include "../../c-code/lib_enc/swb_bwe_enc_fx.c"
#include "stat_enc_fx.h"

#define SPECTRUM 1024

/* A spectrum of the loudness the encoder sees: noise plus a few sharp peaks per 32-bin group. */
static void make_spectrum(Word16 *x, int n, int magnitude)
{
    int draw = random_range(0, 9), peaky = draw < 6 ? 0 : (draw < 9 ? 1 : 2);
    for (int i = 0; i < n; i++) x[i] = (Word16)random_range(-magnitude, magnitude);
    if (random_range(0, 2) == 0)    /* groups of very different level, so the spread of the group means matters */
        for (int i = 0; i < n; i += 32) {
            int shift = random_range(0, 5);
            for (int k = 0; k < 32 && i + k < n; k++) x[i + k] = (Word16)(x[i + k] >> shift);
        }
    if (peaky)
        for (int i = 0; i < n; i += 32)
            if (next_random() & 1) {
                int top = magnitude * (peaky == 2 ? 30 : 6);
                if (top > 32767) top = 32767;
                int peak = random_range(magnitude, top);
                x[i + random_range(0, 31)] = (Word16)((next_random() & 1) ? peak : -peak);
            }
}

static void case_fenv_q(void)
{
    Word16 x[2], cb_x[2];
    x[0] = (Word16)random_range(-3000, 12000); x[1] = (Word16)random_range(-3000, 12000);
    cb_x[0] = x[0]; cb_x[1] = x[1];
    put16("x", x, 2);
    Word16 index = WB_BWE_fenv_q_fx(cb_x, F_2_5_fx, 32, 2);
    arrow(); put1("index", index); put16("x", cb_x, 2); end_line();
}

static void case_fd_bwe_class(void)
{
    static const Word16 extls[] = {WB_BWE, SWB_BWE, FB_BWE};
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    Word16 spectrum[SPECTRUM];
    int magnitude = random_range(1, 3000);
    make_spectrum(spectrum, SPECTRUM, magnitude);
    st->extl_fx = extls[random_range(0, 2)];
    st->last_extl_fx = (next_random() & 1) ? st->extl_fx : extls[random_range(0, 2)];
    st->prev_global_gain_fx = (next_random() & 3) ? (Word32)random_range(1, 1 << 24) << random_range(0, 6) : 0;
    st->prev_Q_shb = (Word16)random_range(0, 12);
    st->prev_mode_fx = (Word16)random_range(0, 3);
    st->modeCount_fx = (Word16)random_range(0, (next_random() & 3) ? 1 : 13);
    Word32 gain = (Word32)random_range(1, 1 << 24) << random_range(0, 6);
    Word16 tilt = (Word16)random_range(0, 20000), q_syn = (Word16)random_range(0, 12), q_shb = (Word16)random_range(0, 12);
    put1("extl", st->extl_fx); put1("last_extl", st->last_extl_fx); put1("prev_gain", st->prev_global_gain_fx);
    put1("prev_q_shb", st->prev_Q_shb); put1("prev_mode", st->prev_mode_fx); put1("mode_count", st->modeCount_fx);
    put1("gain", gain); put1("tilt", tilt); put1("q_syn", q_syn); put1("q_shb", q_shb);
    put16("spectrum", spectrum, SPECTRUM);
    Word16 mode = FD_BWE_class_fx(spectrum, gain, tilt, q_syn, q_shb, st);
    arrow(); put1("mode", mode); put1("mode_count", st->modeCount_fx); end_line();
    free(st);
}

static void case_tonality(void)
{
    Word16 org[80], gen[80], sfm_org, sfm_gen;
    Word16 length = (Word16)random_range(1, 80);
    int mag = random_range(1, 30000);
    for (int i = 0; i < length; i++) {
        org[i] = (Word16)random_range(-mag, mag);
        gen[i] = (Word16)random_range(-32768, 32767) >> random_range(0, 10);
        if ((next_random() & 15) == 0) org[i] = 0;
        if ((next_random() & 15) == 0) gen[i] = 0;
    }
    put16("org", org, length); put16("gen", gen, length); put1("length", length);
    calculate_Tonality_fx(org, gen, &sfm_org, &sfm_gen, length);
    arrow(); put1("sfm_org", sfm_org); put1("sfm_gen", sfm_gen); end_line();
}

static void case_energy_control(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    Word16 spectrum[SPECTRUM], factor[SWB_FENV];
    Word16 core, extl, mode, coder_type, offset = 0, q = (Word16)random_range(0, 14);
    int kind = random_range(0, 2);
    int magnitude = random_range(1, 3000);
    make_spectrum(spectrum, SPECTRUM, magnitude);
    if (kind == 0) {            /* WB BWE at the ACELP core */
        core = ACELP_CORE; extl = WB_BWE; mode = (Word16)(next_random() & 1 ? NORMAL : HARMONIC);
    } else if (kind == 1) {     /* SWB / FB BWE at the ACELP core */
        core = ACELP_CORE; extl = (next_random() & 1) ? SWB_BWE : FB_BWE; mode = (Word16)random_range(0, 3);
    } else {                    /* HQ generic */
        core = HQ_CORE; extl = (Word16)random_range(-1, 0); offset = (next_random() & 1) ? HQ_GENERIC_FOFFSET_24K4 : HQ_GENERIC_FOFFSET_32K;
        mode = (Word16)random_range(0, 3);
    }
    coder_type = (Word16)random_range(0, 5);
    st->extl_fx = extl;
    st->total_brate_fx = (next_random() & 1) ? 13200 : 7200;
    st->prev_L_swb_norm1_fx = (Word16)random_range(8, 24);
    for (int i = 0; i < SWB_FENV; i++) factor[i] = 0x1234;
    put1("core", core); put1("extl", extl); put1("mode", mode); put1("coder_type", coder_type);
    put1("offset", offset); put1("q", q); put1("total_brate", st->total_brate_fx);
    put1("prev_norm", st->prev_L_swb_norm1_fx);
    put16("spectrum", spectrum, SPECTRUM);
    energy_control_fx(st, core, mode, coder_type, spectrum, offset, factor, q);
    arrow(); put16("factor", factor, SWB_FENV); put1("prev_norm", st->prev_L_swb_norm1_fx); end_line();
    free(st);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } table[] = {
        {"fenv_q", case_fenv_q}, {"fd_bwe_class", case_fd_bwe_class}, {"tonality", case_tonality},
        {"energy_control", case_energy_control},
    };
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (size_t t = 0; t < sizeof(table) / sizeof(table[0]); t++) {
        if (strcmp(argv[2], table[t].name)) continue;
        for (long i = 0, n = atol(argv[3]); i < n; i++) table[t].fn();
        return 0;
    }
    fprintf(stderr, "unknown function %s\n", argv[2]);
    return 2;
}
