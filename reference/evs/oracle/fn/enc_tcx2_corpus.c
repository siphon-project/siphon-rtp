/* Function-level oracle for the encoder's TNS and arithmetic-coder functions on inputs the encoder's
 * own frames do not reach in numbers: lib_enc/tns_base_enc.c (DetectTnsFilt, EncodeTnsData, WriteTnsData),
 * lib_com/arith_coder.c (powfp_odd2) and lib_enc/arith_coder_enc.c (the scale search, kMax and the
 * range coding, whose statics this file reaches by including it).
 *
 *   fn_enc_tcx2_corpus corpus powfp COUNT SEED          powfp_odd2 over bases and exponents
 *   fn_enc_tcx2_corpus corpus sfm COUNT SEED            SFM_Cal on spectra from silent to saturating the sum of magnitudes
 *   fn_enc_tcx2_corpus corpus tns_detect COUNT SEED     DetectTnsFilt on spectra with bursts, quiet parts
 *   fn_enc_tcx2_corpus corpus tns_write COUNT SEED      EncodeTnsData then WriteTnsData of random filters
 *   fn_enc_tcx2_corpus corpus tns_analysis COUNT SEED   TNSAnalysis of TCX-20, TCX-10 and two TCX-5 windows
XX         estimate_scale, find_max_scale, rateloop, find_kMax
 *                                                       and tcx_arith_encode on an envelope the encoder builds
 *
 * The TNS configurations come from InitTnsConfiguration over the bandwidths and rates the encoder uses.
 */
#include <math.h>
#include "enc_hq_common.h"

#include "../../c-code/lib_enc/arith_coder_enc.c"

static void put_tns_config(const STnsConfig *config)
{
    put1("max_order", config->maxOrder); put1("n_max_filters", config->nMaxFilters);
    put16("borders", config->iFilterBorders, 3);
    for (int i = 0; i < config->nMaxFilters; i++) {
        char name[32];
        sprintf(name, "param%d", i);
        Word16 parameters[4] = {config->pTnsParameters[i].startLineFrequency, config->pTnsParameters[i].nSubdivisions, config->pTnsParameters[i].minPredictionGain, config->pTnsParameters[i].minAvgSqrCoef};
        put16(name, parameters, 4);
    }
}

static void put_tns_data(const char *name, const STnsData *data)
{
    char key[32];
    put1(name, data->nFilters);
    for (int i = 0; i < TNS_MAX_NUM_OF_FILTERS; i++) {
        Word16 values[3 + TNS_MAX_FILTER_ORDER];
        values[0] = data->filter[i].spectrumLength; values[1] = data->filter[i].order;
        values[2] = data->filter[i].predictionGain;
        for (int k = 0; k < TNS_MAX_FILTER_ORDER; k++) values[3 + k] = data->filter[i].coefIndex[k];
        sprintf(key, "%s_f%d", name, i);
        put16(key, values, 3 + TNS_MAX_FILTER_ORDER);
        sprintf(key, "%s_c%d", name, i);
        put1(key, data->filter[i].avgSqrCoef);
    }
}

/* A configuration as the encoder builds one: the sample rate of a bandwidth, the number of coded lines
 * of that bandwidth, the IGF stop frequency (when IGF runs) and a rate. Returns the index of the filter
 * layout of the current frame in the pair InitTnsConfigs fills. */
static void random_config(STnsConfig *config)
{
    static const Word32 sample_rates[] = {16000, 32000, 48000};
    static const Word16 coded_lines[] = {320, 640, 960};
    static const Word32 rates[] = {9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000};
    int bandwidth = random_range(0, 2);
    Word32 rate = rates[random_range(0, 8)];
    STnsConfig configs[2][2];
    Word16 igf_stop = (Word16)(bandwidth >= 1 && rate <= 48000 ? random_range(2000, 14000) : 0);
    memset(configs, 0, sizeof(configs));
    InitTnsConfigs(sample_rates[bandwidth], coded_lines[bandwidth], configs, igf_stop, rate);
    /* any of the three filled layouts: [0][0] (TCX10, rates above 32 kbit/s), [1][0], [1][1] */
    int pick = random_range(0, rate > 32000 ? 2 : 1);
    *config = pick == 0 ? configs[1][0] : (pick == 1 ? configs[1][1] : configs[0][0]);
    /* a filter covers at least a line (TnsFilter asserts it), and DetectTnsFilt keeps a subdivision of a
     * filter's lines in a 325-sample buffer */
    for (int i = 0; i < config->nMaxFilters; i++) {
        int lines = config->iFilterBorders[i] - config->iFilterBorders[i + 1];
        if (lines <= 0 || lines / config->pTnsParameters[i].nSubdivisions >= 325) { random_config(config); return; }
    }
}

static void random_tns_data(const STnsConfig *config, STnsData *data)
{
    memset(data, 0, sizeof(*data));
    ResetTnsData(data);
    data->nFilters = (Word16)random_range(0, config->nMaxFilters);
    for (int i = 0; i < data->nFilters; i++) {
        int max_order = config->maxOrder < TNS_MAX_FILTER_ORDER ? config->maxOrder : TNS_MAX_FILTER_ORDER;
        data->filter[i].order = (Word16)random_range(1, max_order > 0 ? max_order : 1);
        for (int k = 0; k < TNS_MAX_FILTER_ORDER; k++)
            data->filter[i].coefIndex[k] = k < data->filter[i].order ? (Word16)random_range(-8, 7) : 0;
    }
}

/* TNSAnalysis on a spectrum with bursts, with a different random configuration in each of the four
 * slots (so the TCX-5 rearrangement runs on both sides of its length test), and the frame lengths
 * of the frame sizes. */
static void case_tns_analysis(void)
{
    static TCX_config tcx_cfg;
    static const Word16 frame_lengths[] = {320, 480, 640, 960};
    Word32 spectrum[960];
    STnsData data;
    Word16 gain = 0;
    Word8 use_tns = 0;
    memset(&tcx_cfg, 0, sizeof(tcx_cfg));
    tcx_cfg.fIsTNSAllowed = 1;
    for (int i = 0; i < 2; i++)
        for (int j = 0; j < 2; j++) random_config(&tcx_cfg.tnsConfig[i][j]);
    Word16 mode = (Word16)random_range(1, 3);
    Word8 after_acelp = (Word8)random_range(0, 1);
    Word16 l_frame = frame_lengths[random_range(0, 3)];
    const STnsConfig *selected = &tcx_cfg.tnsConfig[mode == TCX_20][after_acelp];
    int lines = selected->iFilterBorders[0] > 0 ? selected->iFilterBorders[0] : 320;
    double position = random_range(1, 200) / 100.0;
    int scale = random_range(8, 26);
    for (int k = 0; k < 960; k++) {
        double v = cos(3.14159265358979 * (k + 0.5) * position * 4 / (double)lines) + random_range(-100, 100) / 300.0;
        spectrum[k] = (Word32)(v * (double)(1 << scale));
    }
    put_tns_config(selected); put32("spectrum", spectrum, 960);
    put1("l_frame", l_frame); put1("mode", mode); put1("after_acelp", after_acelp);
    int with_gain = mode == TCX_20 && selected->nMaxFilters == 1; /* the reference asserts a single filter */
    put1("has_gain", with_gain);
    memset(&data, 0, sizeof(data));
    TNSAnalysis(&tcx_cfg, l_frame, 0, mode, after_acelp, spectrum, &data, &use_tns, with_gain ? &gain : NULL);
    arrow(); put32("spectrum", spectrum, 960); put1("use", use_tns); put_tns_data("data", &data);
    if (with_gain) put1("gain", gain);
    end_line();
}

static void case_sfm(void)
{
    Word32 magn[200];
    int n = random_range(1, 200), style = random_range(0, 3);
    for (int k = 0; k < n; k++) {
        if (style == 0) magn[k] = (Word32)random_range(-100000, 100000) << random_range(0, 10);
        else if (style == 1) magn[k] = random32();
        else if (style == 2) magn[k] = (random_range(0, 3) == 0) ? (Word32)0x40000000 + random_range(0, 1 << 20) : (Word32)random_range(-9, 9);
        else magn[k] = (Word32)random_range(-3, 3);
    }
    put1("n", n); put32("magn", magn, n);
    arrow(); put1("result", SFM_Cal(magn, (Word16)n)); end_line();
}

static void case_powfp(void)
{
    Word16 base = (next_random() & 1) ? (Word16)random_range(30000, 32767) : (Word16)random_range(0, 32767);
    int pick = random_range(0, 3);
    Word16 exp = pick == 0 ? (Word16)random_range(0, 3) : pick == 1 ? (Word16)random_range(0, 64) : pick == 2 ? (Word16)random_range(0, 600) : (Word16)random_range(0, 2047);
    Word16 out1, out2;
    powfp_odd2(base, exp, &out1, &out2);
    put1("base", base); put1("exp", exp);
    arrow(); put1("out1", out1); put1("out2", out2); end_line();
}

/* A spectrum with temporal structure: a few bursts (cosines across the frequency lines), a noise floor,
 * quiet stretches that fall below the energy threshold of a subdivision. */
static void case_tns_detect(void)
{
    STnsConfig config;
    Word32 spectrum[960];
    Word16 gain = 0;
    STnsData data;
    random_config(&config);
    int lines = config.iFilterBorders[0] > 0 ? config.iFilterBorders[0] : 320;
    int bursts = random_range(0, 3);
    double position[3], weight[3];
    int scale = random_range(8, 26);
    for (int b = 0; b < 3; b++) { position[b] = random_range(1, 200) / 100.0; weight[b] = random_range(1, 100) / 100.0; }
    for (int k = 0; k < 960; k++) {
        double v = 0;
        for (int b = 0; b < bursts; b++) v += weight[b] * cos(3.14159265358979 * (k + 0.5) * position[b] * 4 / (double)lines);
        v += random_range(-100, 100) / 400.0;
        spectrum[k] = (Word32)(v * (double)(1 << scale) * (random_range(0, 9) == 0 ? 0.0 : 1.0));
        if (k >= lines) spectrum[k] = 0;
    }
    if (random_range(0, 5) == 0) { /* a quiet stretch inside a filter's range */
        int from = random_range(0, lines - 40), n = random_range(10, 40);
        for (int k = from; k < from + n; k++) spectrum[k] = random_range(-3, 3);
    }
    if (random_range(0, 9) == 0) memset(spectrum, 0, sizeof(spectrum));
    int with_gain = config.nMaxFilters == 1 && random_range(0, 1);
    put_tns_config(&config); put32("spectrum", spectrum, 960); put1("has_gain", with_gain);
    Word16 result = DetectTnsFilt(&config, spectrum, &data, with_gain ? &gain : NULL);
    arrow(); put1("result", result); put_tns_data("data", &data);
    if (with_gain) put1("gain", gain);
    end_line();
}

static void case_tns_write(void)
{
    STnsConfig config;
    STnsData data;
    Word16 stream[64], size = 0, bits = 0, size2 = 0, bits2 = 0;
    Encoder_State_fx *st = hq_new_state();
    random_config(&config);
    random_tns_data(&config, &data);
    memset(stream, 0, sizeof(stream));
    put_tns_config(&config); put_tns_data("data", &data);
    EncodeTnsData(&config, &data, stream, &size, &bits);
    WriteTnsData(&config, stream, &size2, st, &bits2);
    arrow(); put1("size", size); put1("bits", bits); put16("stream", stream, size);
    put1("size2", size2); put1("bits2", bits2); put_indices(st);
    end_line();
    free(st);
}

/* The envelope of tcx_arith_encode_envelope, built by the encoder's own functions, and the spectrum it
 * is quantised against. */
static void case_arith(void)
{
    static const int lengths[] = {64, 128, 192, 256, 320, 384, 448, 512, 640};
    Word32 env[N_MAX_ARI], spectrum[N_MAX_ARI];
    Word16 *envelope = (Word16 *)env, envelope_copy[N_MAX_ARI], exponents[N_MAX_ARI], lsp[M], A[M + 1];
    Word8 flags[N_MAX_ARI];
    Word16 q[N_MAX_ARI + 64], signs[N_MAX_ARI], prm[2000];
    int n = lengths[random_range(0, 8)];
    Word16 envelope_e, spectrum_e = (Word16)random_range(0, 12), target_bits = (Word16)random_range(120, 1100);
    Word16 deadzone = (Word16)random_range(0x1000, 0x5000), fac_in = (Word16)random_range(0x3000, 0x5000);
    Word16 scale_e1, scale_e2, scale_e3, fac = fac_in;
    int comb = random_range(4, 40), style = random_range(0, 2);

    for (int i = 0; i < M; i++) lsp[i] = (Word16)(1500 + i * 1900 + random_range(-400, 400));
    E_LPC_f_lsp_a_conversion(lsp, A, M);
    tcx_arith_render_envelope(A, (Word16)n, (Word16)n, (Word16)random_range(20000, 28000), 32767, (random_range(0, 1) ? GAMMA1_INV : GAMMA16k_INV), env);
    tcx_arith_scale_envelope((Word16)n, (Word16)n, env, target_bits, (Word16)random_range(0, 1), envelope, &envelope_e);
    memcpy(envelope_copy, envelope, sizeof(Word16) * n);
    for (int k = 0; k < n; k++) exponents[k] = round_fx(expfp(envelope[k], sub(envelope_e, 1 + 15)));
    for (int k = 0; k < n; k++) {
        Word32 v;
        if (style == 0) v = (Word32)random_range(0, 3000) << random_range(0, 18);
        else if (style == 1) v = (k % comb < 3) ? ((Word32)random_range(0, 100000) << random_range(4, 14)) : ((Word32)random_range(0, 300) << random_range(0, 10));
        else v = (random_range(0, 5) == 0) ? ((Word32)random_range(0, 20000) << random_range(0, 12)) : 0;
        spectrum[k] = v; flags[k] = (Word8)random_range(0, 1); signs[k] = (Word16)random_range(0, 1);
    }
    if (random_range(0, 15) == 0) { for (int k = 0; k < n; k++) spectrum[k] = 0; spectrum[random_range(0, n - 1)] = 1 << 20; }
    for (int k = 0; k < n; k++) if (exponents[k] < 2) exponents[k] = 2;

    put1("n", n); put1("spectrum_e", spectrum_e); put1("envelope_e", envelope_e); put1("target_bits", target_bits);
    put1("deadzone", deadzone); put1("fac", fac_in);
    put32("spectrum", spectrum, n); put16("envelope", envelope_copy, n); put16("exponents", exponents, n);
    { Word16 fl[N_MAX_ARI]; for (int k = 0; k < n; k++) fl[k] = flags[k]; put16("flags", fl, n); }
    put16("signs", signs, n);

    Word16 estimate = tcx_arith_estimate_scale(spectrum, spectrum_e, (Word16)n, envelope_copy, envelope_e, &scale_e1);
    Word16 maximum = tcx_arith_find_max_scale(spectrum, spectrum_e, (Word16)n, envelope_copy, envelope_e, exponents, deadzone, &scale_e2);
    Word16 best = tcx_arith_rateloop(spectrum, spectrum_e, (Word16)n, envelope_copy, envelope_e, exponents, target_bits, deadzone, flags, &fac, &scale_e3);
    Word16 k_max = tcx_arith_find_kMax(spectrum, spectrum_e, (Word16)n, best, scale_e3, deadzone, flags);
    Word32 rounding = L_mult(deadzone, 1);
    Word16 shift = add(sub(spectrum_e, 15), scale_e3);
    memset(q, 0, sizeof(q));
    for (int k = 0; k <= k_max; k++) q[k] = extract_h(L_add(L_shl(Mpy_32_16_1(spectrum[k], best), shift), rounding));
    memset(prm, 0, sizeof(prm));
    /* half of the cases code into a smaller budget than the scale was searched for, which makes the
     * coder lower and drop lines */
    Word16 enc_bits = random_range(0, 1) ? target_bits : (Word16)random_range(target_bits / 4 + 20, target_bits);
    Word16 bits = tcx_arith_encode(q, signs, k_max, (Word16)n, exponents, enc_bits, prm);
    arrow();
    put1("enc_bits", enc_bits);
    put1("estimate", estimate); put1("estimate_e", scale_e1); put1("maximum", maximum); put1("maximum_e", scale_e2);
    put1("best", best); put1("best_e", scale_e3); put1("fac_out", fac); put1("k_max", k_max);
    put16("q", q, n); put1("bits", bits); put16("prm", prm, enc_bits + 16);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "powfp")) case_powfp();
        else if (!strcmp(argv[2], "sfm")) case_sfm();
        else if (!strcmp(argv[2], "tns_analysis")) case_tns_analysis();
        else if (!strcmp(argv[2], "tns_detect")) case_tns_detect();
        else if (!strcmp(argv[2], "tns_write")) case_tns_write();
        else if (!strcmp(argv[2], "arith")) case_arith();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
