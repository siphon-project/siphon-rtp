/* Function-level oracle for the MODE2 ACELP coder's helpers on the paths the conformance runs of
 * the encoder (enc_acelp_mode2_capture.c) do not reach: the clipping decisions (Mode2_gp_clip,
 * the pitch gain clip of E_ACELP_adaptive_codebook, the limited gain codebook of gain_enc), the
 * channel-aware variants of the adaptive codebook and of the pitch coder (rf_mode, coder types 8
 * and 9), E_ACELP_xy1_corr without the energy limit, the gains of noisy speech, the pulse
 * configuration switch at a frame length change, and the functions the conformance runs reach
 * only through their callers (limit_T0_voiced2, E_ACELP_xh_corr, E_UTIL_f_convolve,
 * BASOP_Util_lin2dB). The statics are reached by including their sources.
 *
 *   corpus FUNCTION COUNT SEED, FUNCTION one of
 *     f_convolve lin2db target_update xh_corr xy1 adaptive innovative gains gp_clip pit_encode
 *     limit_t0_voiced2
 *
 * Inputs are drawn from the ranges the encoder feeds each function (pitch lags of the two pitch
 * configurations MODE2 runs, excitation and impulse response as random walks, the correlations of
 * the gain quantiser in the form the encoder passes them). */
#include "harness.h"

#include "../../c-code/lib_enc/enc_acelp.c"
#include "../../c-code/lib_enc/pit_enc_fx.c"

#define SUBFR 64
#define EXC_HISTORY 320

static Word32 random_log(int low_bits, int high_bits)
{
    int bits = random_range(low_bits, high_bits);
    return (Word32)(((Word32)1 << bits) + (Word32)(next_random() & (((Word32)1 << bits) - 1)));
}

static void put_corr(const char *name, const ACELP_CbkCorr *g_corr)
{
    Word16 values[12];
    values[0] = g_corr->xx; values[1] = g_corr->y1y1; values[2] = g_corr->y2y2;
    values[3] = g_corr->xy1; values[4] = g_corr->xy2; values[5] = g_corr->y1y2;
    values[6] = g_corr->xx_e; values[7] = g_corr->y1y1_e; values[8] = g_corr->y2y2_e;
    values[9] = g_corr->xy1_e; values[10] = g_corr->xy2_e; values[11] = g_corr->y1y2_e;
    put16(name, values, 12);
}

static void random_corr(ACELP_CbkCorr *g_corr)
{
    g_corr->xx = (Word16)random_range(8000, 32767);
    g_corr->y1y1 = (Word16)random_range(16384, 32767);
    g_corr->y2y2 = (Word16)random_range(8000, 32767);
    g_corr->xy1 = (Word16)random_range(-32768, 32767);
    g_corr->xy2 = (Word16)random_range(-32768, 32767);
    g_corr->y1y2 = (Word16)random_range(-32768, 32767);
    g_corr->xx_e = (Word16)random_range(4, 26);
    g_corr->y1y1_e = (Word16)random_range(4, 26);
    g_corr->y2y2_e = (Word16)random_range(0, 12);
    g_corr->xy1_e = (Word16)random_range(4, 26);
    g_corr->xy2_e = (Word16)random_range(4, 18);
    g_corr->y1y2_e = (Word16)random_range(4, 18);
}

/* A decaying impulse response in the scaling the coder uses (first tap about 2^11 .. 2^13). */
static void random_impulse_response(Word16 *h)
{
    int peak = (int)random_log(10, 13);
    for (int i = 0; i < SUBFR; i++) {
        int scale = peak >> (i / 4);
        h[i] = (Word16)(scale ? random_range(-scale, scale) : 0);
    }
}

static void case_f_convolve(void)
{
    Word16 x[SUBFR], h[SUBFR], y[SUBFR];
    random_signal(x, SUBFR, (int)random_log(6, 15)); random_impulse_response(h);
    if (next_random() % 6 == 0) random_signal(h, SUBFR, (int)random_log(6, 15));
    for (int i = 0; i < SUBFR; i++) y[i] = 0x5a5a;
    put16("x", x, SUBFR); put16("h", h, SUBFR);
    E_UTIL_f_convolve(x, h, y, SUBFR);
    arrow(); put16("y", y, SUBFR); end_line();
}

static void case_lin2db(void)
{
    Word32 x = next_random() % 16 == 0 ? (Word32)random_range(0, 5) : (random_log(0, 30) & 0x7fffffff);
    Word16 e = (Word16)random_range(-24, 24), energy = (Word16)(next_random() & 1);
    put1("x", x); put1("x_e", e); put1("energy", energy);
    arrow(); put1("db", BASOP_Util_lin2dB(x, e, energy)); end_line();
}

static void case_target_update(void)
{
    Word16 x[SUBFR], y[SUBFR], x2[SUBFR];
    Word16 gain = next_random() % 4 == 0 ? (Word16)random_range(0, 3) : (Word16)random_range(0, 32767);
    if (next_random() % 8 == 0) gain = 1 << 14;
    random_signal(x, SUBFR, (int)random_log(6, 15)); random_signal(y, SUBFR, (int)random_log(6, 15));
    for (int i = 0; i < SUBFR; i++) x2[i] = 0x5a5a;
    put16("x", x, SUBFR); put16("y", y, SUBFR); put1("gain", gain);
    E_ACELP_codebook_target_update(x, x2, y, gain, SUBFR);
    arrow(); put16("x2", x2, SUBFR); end_line();
}

static void case_xh_corr(void)
{
    Word16 x[SUBFR], h[SUBFR], y[SUBFR];
    random_signal(x, SUBFR, (int)random_log(6, 14)); random_impulse_response(h);
    for (int i = 0; i < SUBFR; i++) y[i] = 0x5a5a;
    put16("x", x, SUBFR); put16("h", h, SUBFR);
    E_ACELP_xh_corr(x, y, h, SUBFR);
    arrow(); put16("y", y, SUBFR); end_line();
}

static void case_xy1(void)
{
    Word16 xn[SUBFR], y1[SUBFR];
    ACELP_CbkCorr g_corr;
    Word16 norm_flag = (Word16)(next_random() & 1), exp_xn = (Word16)random_range(0, 9), gain;
    int magnitude = (int)random_log(6, 14);
    random_signal(xn, SUBFR, magnitude); random_signal(y1, SUBFR, (int)random_log(6, 14));
    if (next_random() % 3 == 0) for (int i = 0; i < SUBFR; i++) y1[i] = (Word16)(xn[i] - xn[i] / 8 + random_range(-8, 8));
    if (next_random() % 8 == 0) for (int i = 0; i < SUBFR; i++) y1[i] = (Word16)(-y1[i]);
    memset(&g_corr, 0, sizeof(g_corr));
    put16("xn", xn, SUBFR); put16("y1", y1, SUBFR); put1("norm_flag", norm_flag); put1("exp_xn", exp_xn);
    gain = E_ACELP_xy1_corr(xn, y1, &g_corr, norm_flag, SUBFR, exp_xn);
    arrow(); put1("gain", gain); put_corr("g_corr", &g_corr); end_line();
}

/* The two pitch configurations MODE2 runs. */
typedef struct { Word16 pit_min, pit_fr1, pit_fr1b, pit_fr2, pit_max, pit_res_max, l_frame; } PitchConfig;
static const PitchConfig pitch_configs[2] = {
    {29, 154, 82, 121, 231, 4, 256},
    {36, 165, 165, 36, 289, 6, 320},
};

static void case_adaptive(void)
{
    Word16 buffer[EXC_HISTORY + 320 + 8], h1[SUBFR], xn[SUBFR], y1[SUBFR], pitch_gain, lp_select = -1;
    Word16 prm_area[8], *prm = prm_area;
    ACELP_CbkCorr g_corr;
    /* channel-aware frames only exist at the 12.8 kHz core (resolution 4): at resolution 6 their
     * 4-phase interpolation table would be read at a phase it does not have */
    Word16 rf_mode = (Word16)(next_random() % 4 == 0);
    const PitchConfig *config = &pitch_configs[rf_mode ? 0 : (next_random() & 1)];
    Word16 *exc = buffer + EXC_HISTORY;
    Word16 mode = (Word16)random_range(0, 2);
    Word16 rf_coder_type = rf_mode && next_random() % 2 ? 100 : (Word16)random_range(0, 9);
    Word16 t0_res_max = config->pit_res_max;
    Word16 t0_res = next_random() % 3 == 0 ? (Word16)(t0_res_max / 2) : t0_res_max;
    Word16 t0 = (Word16)random_range(config->pit_min, config->pit_max);
    Word16 t0_frac = (Word16)random_range(0, t0_res - 1);
    Word16 i_subfr = (Word16)(64 * random_range(0, config->l_frame / 64 - 1));
    Word16 clip_gain = (Word16)(next_random() % 2), exp_xn = (Word16)random_range(0, 9);
    int length = EXC_HISTORY + i_subfr + SUBFR + 1;
    random_signal(buffer, EXC_HISTORY + 320 + 8, (int)random_log(8, 13));
    random_impulse_response(h1);
    random_signal(xn, SUBFR, (int)random_log(6, 13));
    for (int i = 0; i < SUBFR; i++) y1[i] = 0x5a5a;
    for (int i = 0; i < 8; i++) prm_area[i] = 0x5a5a;
    memset(&g_corr, 0x5a, sizeof(g_corr));
    pitch_gain = (Word16)random_range(-100, 100);
    put16("exc", buffer, length);
    put1("t0", t0); put1("t0_frac", t0_frac); put1("t0_res", t0_res); put1("t0_res_max", t0_res_max);
    put1("mode", mode); put1("i_subfr", i_subfr); put1("l_frame", config->l_frame);
    put16("h1", h1, SUBFR); put1("clip_gain", clip_gain); put16("xn", xn, SUBFR); put16("y1", y1, SUBFR);
    put_corr("g_corr", &g_corr); put1("pitch_gain", pitch_gain); put1("exp_xn", exp_xn);
    put1("rf_mode", rf_mode); put1("rf_coder_type", rf_coder_type);
    E_ACELP_adaptive_codebook(exc, t0, t0_frac, t0_res, t0_res_max, mode, i_subfr, SUBFR, config->l_frame, h1, clip_gain, xn, y1, &g_corr, &prm, &pitch_gain, exp_xn, rf_mode, rf_coder_type, &lp_select);
    arrow();
    put16("exc", buffer, length); put16("y1", y1, SUBFR); put_corr("g_corr", &g_corr);
    put1("prm_count", prm - prm_area); put16("prm", prm_area, prm - prm_area);
    put1("pitch_gain", pitch_gain); put1("lp_select", lp_select);
    end_line();
}

static void case_innovative(void)
{
    /* the pulse configurations MODE2 ACELP runs, with the search method the core selects */
    static const struct { Word16 mode; Word8 autocorrelation; Word16 l_frame; } choices[] = {
        {6, 0, 256}, {7, 0, 256}, {8, 0, 256}, {9, 0, 256}, {10, 0, 256},
        {13, 1, 320}, {14, 1, 320}, {24, 1, 320}, {25, 1, 320}, {26, 1, 320},
        {38, 1, 256}, {39, 1, 256}, {40, 1, 256}};
    static const Word32 rates[] = {9600, 16400, 24400};
    int pick = (int)(next_random() % (sizeof(choices) / sizeof(choices[0])));
    Word16 buffer[320 + 8], h1[SUBFR], xn[SUBFR], cn[SUBFR], y1[SUBFR], y2[SUBFR], code[SUBFR], aq[M + 1];
    Word16 prm_area[16], *prm = prm_area;
    Word16 mode = choices[pick].mode, l_frame = choices[pick].l_frame;
    Word8 autocorrelation = choices[pick].autocorrelation;
    Word16 last_l_frame = next_random() % 3 == 0 ? (Word16)(l_frame == 256 ? 320 : 256) : l_frame;
    Word32 total_brate = rates[next_random() % 3];
    Word16 i_subfr = (Word16)(64 * random_range(0, l_frame / 64 - 1));
    Word16 t0 = (Word16)random_range(34, 231), t0_res = (Word16)(next_random() & 1 ? 4 : 2);
    Word16 t0_frac = (Word16)random_range(0, t0_res - 1);
    Word16 gain_pit = (Word16)random_range(0, 19661), tilt_code = (Word16)random_range(0, 16384);
    Word16 shift = (Word16)random_range(0, 2);
    Word16 formant_enh = (Word16)(next_random() & 1), formant_tilt = (Word16)(next_random() % 4 == 0);
    Word16 pitch_sharpening = (Word16)(next_random() & 1), pre_emphasis = (Word16)(next_random() & 1);
    Word16 phase_scrambling = (Word16)(next_random() % 4 == 0);
    Word16 formant_enh_num = (Word16)random_range(14000, 22000), formant_enh_den = (Word16)random_range(20000, 30000);
    random_signal(buffer, 320 + 8, (int)random_log(8, 13));
    random_impulse_response(h1);
    random_signal(xn, SUBFR, (int)random_log(6, 12)); random_signal(cn, SUBFR, (int)random_log(6, 12));
    random_signal(y1, SUBFR, (int)random_log(6, 12));
    for (int i = 0; i < SUBFR; i++) { y2[i] = 0x5a5a; code[i] = 0x5a5a; }
    for (int i = 0; i < 16; i++) prm_area[i] = 0x5a5a;
    aq[0] = 4096;
    for (int i = 1; i <= M; i++) aq[i] = (Word16)random_range(-1500, 1500);
    put16("exc", buffer, i_subfr + SUBFR);
    put1("t0", t0); put1("t0_frac", t0_frac); put1("t0_res", t0_res);
    put1("gain_pit", gain_pit); put1("tilt_code", tilt_code); put1("mode", mode);
    put1("formant_enh", formant_enh); put1("formant_tilt", formant_tilt);
    put1("formant_enh_num", formant_enh_num); put1("formant_enh_den", formant_enh_den);
    put1("pitch_sharpening", pitch_sharpening); put1("pre_emphasis", pre_emphasis);
    put1("phase_scrambling", phase_scrambling); put1("i_subfr", i_subfr);
    put16("aq", aq, M + 1); put16("h1", h1, SUBFR); put16("xn", xn, SUBFR); put16("cn", cn, SUBFR);
    put16("y1", y1, SUBFR); put1("acelpautoc", autocorrelation); put1("shift", shift);
    put1("l_frame", l_frame); put1("last_l_frame", last_l_frame); put1("total_brate", total_brate);
    Carry = (Flag)(next_random() & 1);
    put1("carry", Carry);
    E_ACELP_innovative_codebook(buffer, t0, t0_frac, t0_res, gain_pit, tilt_code, mode, formant_enh, formant_tilt, formant_enh_num, formant_enh_den, pitch_sharpening, pre_emphasis, phase_scrambling, i_subfr, aq, h1, xn, cn, y1, y2, autocorrelation, &prm, code, shift, l_frame, last_l_frame, total_brate);
    arrow();
    put16("y2", y2, SUBFR); put16("code", code, SUBFR);
    put1("prm_count", prm - prm_area); put16("prm", prm_area, prm - prm_area);
    put1("carry", Carry);
    end_line();
}

static void case_gains(void)
{
    static const Word16 modes[] = {1, 2, 3, 6, 7};
    Word16 code[SUBFR], code2[SUBFR], gain_pit, gains_mode = modes[next_random() % 5];
    Word16 mean_ener_code = (Word16)random_range(0, 12000), clip_gain = (Word16)(next_random() & 1);
    Word16 noisy = (Word16)(next_random() & 1), gain_inov, prm_area[2], *prm = prm_area;
    Word32 gain_code, past_gcode, gain_code2 = random32();
    ACELP_CbkCorr g_corr;
    random_signal(code, SUBFR, (int)random_log(5, 12)); random_signal(code2, SUBFR, (int)random_log(5, 12));
    random_corr(&g_corr);
    if (gains_mode == 6 || gains_mode == 7) { g_corr.y1y1 = 0; g_corr.xy1 = 0; }
    gain_pit = (Word16)random_range(-100, 20000);
    prm_area[0] = prm_area[1] = 0x5a5a;
    put16("code", code, SUBFR); put1("gains_mode", gains_mode); put1("mean_ener_code", mean_ener_code);
    put1("clip_gain", clip_gain); put_corr("g_corr", &g_corr); put1("gain_pit", gain_pit);
    put1("gain_code2", gain_code2); put16("code2", code2, SUBFR); put1("noisy_speech_flag", noisy);
    encode_acelp_gains(code, gains_mode, mean_ener_code, clip_gain, &g_corr, &gain_pit, &gain_code, &prm, &past_gcode, &gain_inov, SUBFR, code2, &gain_code2, (Word8)noisy);
    arrow();
    put1("gain_pit", gain_pit); put1("gain_code", gain_code);
    put1("prm_count", prm - prm_area); put16("prm", prm_area, prm - prm_area);
    put1("past_gcode", past_gcode); put1("gain_inov", gain_inov); put1("gain_code2", gain_code2);
    end_line();
}

static void case_gp_clip(void)
{
    Word16 voicing[3], xn[SUBFR], mem[6];
    Word16 i_subfr = (Word16)(64 * random_range(0, 4)), coder_type = (Word16)random_range(0, 4);
    Word16 q_xn = (Word16)random_range(0, 12), result;
    for (int i = 0; i < 3; i++) voicing[i] = (Word16)random_range(0, 32767);
    random_signal(xn, SUBFR, (int)random_log(2, 14));
    if (next_random() % 8 == 0) for (int i = 0; i < SUBFR; i++) xn[i] = 0;
    mem[0] = (Word16)random_range(0, 400); mem[1] = (Word16)random_range(9830, 20000);
    mem[2] = (Word16)random_range(-1500, 3000); mem[3] = (Word16)random_range(0, 60);
    mem[4] = (Word16)random_range(0, 16384); mem[5] = (Word16)random_range(0, 16384);
    if (next_random() % 3 == 0) mem[3] = 51 + (Word16)random_range(0, 5);
    put16("voicing", voicing, 3); put1("i_subfr", i_subfr); put1("coder_type", coder_type);
    put16("xn", xn, SUBFR); put16("mem", mem, 6); put1("q_xn", q_xn);
    result = Mode2_gp_clip(voicing, i_subfr, coder_type, xn, mem, SUBFR, q_xn);
    arrow(); put1("result", result); put16("mem", mem, 6); end_line();
}

static void case_pit_encode(void)
{
    static const Word16 types[] = {0, 1, 2, 3, 4, 8, 9};
    Word16 buffer[EXC_HISTORY + SUBFR + 8], h1[SUBFR], xn[SUBFR], t_op[3], prm_area[2], *prm = prm_area;
    const PitchConfig *config = &pitch_configs[next_random() & 1];
    Word16 *exc = buffer + EXC_HISTORY;
    Word16 coder_type = types[next_random() % 7];
    Word16 i_subfr = (Word16)(64 * random_range(0, config->l_frame / 64 - 1));
    Word16 res = config->pit_res_max;
    Word16 t0_min, t0_min_frac, t0_max, t0_max_frac, t0, t0_frac, t0_res;
    t0 = (Word16)random_range(config->pit_min, config->pit_max);
    t0_res = next_random() % 3 == 0 ? (Word16)(res / 2) : res;
    t0_frac = (Word16)random_range(0, t0_res - 1);
    t0_min = t0_min_frac = t0_max = t0_max_frac = 0;
    for (int i = 0; i < 3; i++) t_op[i] = (Word16)random_range(config->pit_min, config->pit_max);
    random_signal(buffer, EXC_HISTORY + SUBFR + 8, (int)random_log(8, 13));
    random_impulse_response(h1);
    random_signal(xn, SUBFR, (int)random_log(6, 13));
    prm_area[0] = prm_area[1] = 0x5a5a;
    put1("coder_type", coder_type); put1("i_subfr", i_subfr);
    put16("exc", buffer, EXC_HISTORY + SUBFR); put16("t_op", t_op, 3);
    put1("t0_min", t0_min); put1("t0_min_frac", t0_min_frac); put1("t0_max", t0_max); put1("t0_max_frac", t0_max_frac);
    put1("t0", t0); put1("t0_frac", t0_frac); put1("t0_res", t0_res);
    put16("h1", h1, SUBFR); put16("xn", xn, SUBFR);
    put1("pit_min", config->pit_min); put1("pit_fr1", config->pit_fr1); put1("pit_fr1b", config->pit_fr1b);
    put1("pit_fr2", config->pit_fr2); put1("pit_max", config->pit_max); put1("pit_res_max", res);
    Mode2_pit_encode(coder_type, i_subfr, &prm, exc, t_op, &t0_min, &t0_min_frac, &t0_max, &t0_max_frac, &t0, &t0_frac, &t0_res, h1, xn, config->pit_min, config->pit_fr1, config->pit_fr1b, config->pit_fr2, config->pit_max, res);
    arrow();
    put1("t0_min", t0_min); put1("t0_min_frac", t0_min_frac); put1("t0_max", t0_max); put1("t0_max_frac", t0_max_frac);
    put1("t0", t0); put1("t0_frac", t0_frac); put1("t0_res", t0_res);
    put1("prm_count", prm - prm_area); put16("prm", prm_area, prm - prm_area);
    end_line();
}

static void case_limit_t0_voiced2(void)
{
    const PitchConfig *config = &pitch_configs[next_random() & 1];
    Word16 res = (Word16)random_range(2, 6), t_op[3], i_subfr = (Word16)(next_random() & 1 ? 0 : 128);
    Word16 t0_min, t0_min_frac, t0_max, t0_max_frac;
    for (int i = 0; i < 3; i++) t_op[i] = (Word16)random_range(config->pit_min - 3, config->pit_max + 3);
    if (next_random() % 4 == 0) t_op[1] = t_op[0];
    put1("res", res); put16("t_op", t_op, 3); put1("pit_min", config->pit_min); put1("pit_max", config->pit_max);
    put1("i_subfr", i_subfr);
    limit_T0_voiced2(res, t_op, &t0_min, &t0_min_frac, &t0_max, &t0_max_frac, config->pit_min, config->pit_max, i_subfr);
    arrow(); put1("t0_min", t0_min); put1("t0_min_frac", t0_min_frac); put1("t0_max", t0_max); put1("t0_max_frac", t0_max_frac);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "f_convolve")) case_f_convolve();
        else if (!strcmp(argv[2], "lin2db")) case_lin2db();
        else if (!strcmp(argv[2], "target_update")) case_target_update();
        else if (!strcmp(argv[2], "xh_corr")) case_xh_corr();
        else if (!strcmp(argv[2], "xy1")) case_xy1();
        else if (!strcmp(argv[2], "adaptive")) case_adaptive();
        else if (!strcmp(argv[2], "innovative")) case_innovative();
        else if (!strcmp(argv[2], "gains")) case_gains();
        else if (!strcmp(argv[2], "gp_clip")) case_gp_clip();
        else if (!strcmp(argv[2], "pit_encode")) case_pit_encode();
        else if (!strcmp(argv[2], "limit_t0_voiced2")) case_limit_t0_voiced2();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
