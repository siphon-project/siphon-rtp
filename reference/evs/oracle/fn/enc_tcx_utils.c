/* Function-level oracle for the self-contained functions of lib_enc/tcx_utils_enc.c.
 *
 *   fn_enc_tcx_utils corpus FUNCTION COUNT SEED
 *
 * FUNCTION: noise_measure, lowpass, attenuate_nb, psych, sq_gain, scalar_quant, rateloop,
 * quantize_gain, noise_factor, res_q_gain, res_q_spec, ari_res_q_spec. Spectra are in the ranges
 * the encoder produces (the spectrum after FDNS shaping, at the exponents TCX uses), the
 * quantizer chain is driven the way QuantizeSpectrum drives it, so every input is consistent.
 */
#include "enc_hq_common.h"

static const int lengths[] = {160, 200, 256, 320, 400, 512, 640};

static void random_spectrum(Word32 *x, int n)
{
    int style = random_range(0, 3), shift = random_range(2, 16), comb = random_range(3, 40);
    for (int i = 0; i < n; i++) {
        if (style == 0) x[i] = (Word32)random_range(-100000, 100000) << shift;
        else if (style == 1) x[i] = (i % comb < 3) ? ((Word32)random_range(-100000, 100000) << shift) : (Word32)random_range(-300, 300) << (shift - 2);
        else if (style == 2) x[i] = (random_range(0, 6) == 0) ? ((Word32)random_range(-30000, 30000) << shift) : 0;
        else x[i] = (Word32)random_range(-3000, 3000) << (shift + 4);
    }
}

static void random_flags(Word8 *f, int n)
{
    int density = random_range(1, 4);
    for (int i = 0; i < n; i++) f[i] = (Word8)(random_range(0, density) != 0);
    f[0] = 0; /* the reference reads memQuantZeros[-1] when every line qualifies */
}

static void put8(const char *name, const Word8 *x, int n)
{
    printf(" %s=", name);
    for (int i = 0; i < n; i++) printf(i ? ",%d" : "%d", x[i]);
}

static void case_noise_measure(void)
{
    Word32 power[700];
    Word8 flags[700];
    int l_frame = lengths[next_random() % 7];
    int start = random_range(8, l_frame / 3), lowpass = random_range(start + 12, l_frame);
    Word8 reset = (Word8)(next_random() & 1);
    int use_power = next_random() % 16 != 0;
    memset(power, 0, sizeof(power));
    for (int i = 0; i < l_frame; i++) power[i] = (Word32)random_range(0, 1 << 14) << random_range(0, 14);
    if (next_random() % 5 == 0) for (int i = 0; i < l_frame; i += random_range(3, 9)) power[i] = (Word32)random_range(1 << 20, 1 << 29);
    for (int i = 0; i < 700; i++) flags[i] = (Word8)(next_random() & 1);
    put1("l_frame", l_frame); put1("start", start); put1("lowpass", lowpass); put1("reset", reset); put1("use_power", use_power);
    put32("power", power, l_frame); put8("flags", flags, l_frame);
    ComputeSpectrumNoiseMeasure(use_power ? power : NULL, (Word16)l_frame, (Word16)start, reset, flags, (Word16)lowpass);
    arrow(); put8("flags", flags, l_frame); end_line();
}

static void case_lowpass(void)
{
    Word32 power[700];
    int l_frame = lengths[next_random() % 7];
    int lowpass = random_range(32, l_frame);
    Word16 e = (Word16)random_range(8, 40), lp = (Word16)random_range(0, 32767);
    Word8 rect = (Word8)(next_random() & 1);
    int top = random_range(2, lowpass);
    for (int i = 0; i < l_frame; i++) power[i] = i < top ? (Word32)random_range(1 << 14, 1 << 29) : (Word32)random_range(0, 1 << 12);
    for (int i = 0; i < l_frame; i++) if (next_random() % 4 == 0) power[i] = (Word32)random_range(0, 1 << 29);
    put1("l_frame", l_frame); put1("lowpass", lowpass); put1("e", e); put1("lp", lp); put1("rect", rect); put32("power", power, l_frame);
    detectLowpassFac(power, e, (Word16)l_frame, rect, &lp, (Word16)lowpass);
    arrow(); put1("lp", lp); end_line();
}

static void case_attenuate_nb(void)
{
    Word32 x[700];
    int l_frame = lengths[next_random() % 7];
    random_spectrum(x, l_frame);
    put1("l_frame", l_frame); put32("x", x, l_frame);
    attenuateNbSpectrum((Word16)l_frame, x);
    arrow(); put32("x", x, l_frame); end_line();
}

static void case_psych(void)
{
    Word32 x[64];
    Word16 gains[16], gains_e[16];
    for (int i = 0; i < 64; i++) x[i] = (Word32)random_range(-1000000, 1000000) << random_range(0, 10);
    int ge = random_range(-2, 6);
    for (int i = 0; i < 16; i++) { gains[i] = (Word16)random_range(0x4000, 32767); gains_e[i] = (Word16)(ge + random_range(-4, 4)); }
    if (next_random() % 3 == 0) for (int i = 1; i < 16; i++) { gains[i] = gains[0]; gains_e[i] = gains_e[0]; }
    put32("x", x, 64); put16("gains", gains, 16); put16("gains_e", gains_e, 16);
    PsychAdaptLowFreqEmph(x, gains, gains_e);
    arrow(); put32("x", x, 64); end_line();
}

static void case_sq_gain(void)
{
    Word32 x[1200];
    int l_frame = lengths[next_random() % 7];
    Word16 x_e = (Word16)random_range(0, 20), gain_e = 0;
    Word16 nbits = (Word16)random_range(40, 1000);
    random_spectrum(x, l_frame);
    put1("l_frame", l_frame); put1("x_e", x_e); put1("nbits", nbits); put32("x", x, l_frame);
    Word16 gain = SQ_gain(x, x_e, nbits, (Word16)l_frame, &gain_e);
    arrow(); put1("gain", gain); put1("gain_e", gain_e); end_line();
}

/* One quantization the way QuantizeSpectrum starts it. */
static void case_scalar_quant(void)
{
    Word32 x[1200], x_copy[1200];
    Word16 xq[1200];
    Word8 flags[1200];
    int l_frame = lengths[next_random() % 7];
    Word16 x_e = (Word16)random_range(0, 20), gain_e = 0, offset = (Word16)((next_random() & 1) ? 12288 : random_range(0, 32767));
    Word16 alfe = (Word16)(next_random() & 1), nbits = (Word16)random_range(60, 900);
    random_spectrum(x, l_frame);
    random_flags(flags, l_frame);
    Word16 gain = SQ_gain(x, x_e, nbits, (Word16)l_frame, &gain_e);
    if (next_random() % 6 == 0) { gain = (Word16)random_range(1, 32767); gain_e = (Word16)random_range(-3, 12); }
    memset(xq, 0x55, sizeof(xq));
    memcpy(x_copy, x, sizeof(x));
    put1("l_frame", l_frame); put1("x_e", x_e); put1("gain", gain); put1("gain_e", gain_e); put1("offset", offset); put1("alfe", alfe);
    put32("x", x, l_frame); put8("flags", flags, l_frame);
    tcx_scalar_quantization(x, x_e, xq, (Word16)l_frame, gain, gain_e, offset, flags, alfe);
    arrow(); put16("xq", xq, l_frame); put32("x", x, l_frame); end_line();
}

static void case_rateloop(void)
{
    Word32 x[1200];
    Word16 xq[1200], index_buffer[1200 + 2];
    Word8 flags[1200];
    CONTEXT_HM_CONFIG hm, *hmp = NULL;
    int l_frame = lengths[next_random() % 7];
    Word16 x_e = (Word16)random_range(0, 20), gain_e = 0, offset = 12288, gain;
    Word16 target = (Word16)random_range(80, 900), opt = (Word16)random_range(0, 2), period = (Word16)random_range(0, 255);
    Word16 lastnz = -1, n_encoded = -1, stop = 0, sq_bits, sq_bits_no_stop, stop_in;
    int mapped = next_random() % 3 == 0;
    random_spectrum(x, l_frame);
    random_flags(flags, l_frame);
    memset(index_buffer, 0, sizeof(index_buffer));
    hm.indexBuffer = index_buffer;
    if (mapped) { ConfigureContextHm((Word16)l_frame, target, period, -1, &hm); hmp = &hm; }
    gain = SQ_gain(x, x_e, target, (Word16)l_frame, &gain_e);
    tcx_scalar_quantization(x, x_e, xq, (Word16)l_frame, gain, gain_e, offset, flags, 0);
    stop = 0;
    sq_bits = ACcontextMapping_encode2_estimate_no_mem_s17_LC(xq, (Word16)l_frame, &lastnz, &n_encoded, target, &stop, hmp);
    sq_bits_no_stop = sq_bits;
    if (stop != 0) sq_bits = stop;
    stop_in = stop;
    put1("l_frame", l_frame); put1("x_e", x_e); put1("gain", gain); put1("gain_e", gain_e); put1("offset", offset);
    put1("target", target); put1("opt", opt); put1("mapped", mapped); put1("period", period); put1("lastnz", lastnz);
    put1("n_encoded", n_encoded); put1("stop", stop_in); put1("sq_bits_no_stop", sq_bits_no_stop); put1("sq_bits", sq_bits);
    put32("x", x, l_frame); put8("flags", flags, l_frame);
    Word16 ret = tcx_scalar_quantization_rateloop(x, x_e, xq, (Word16)l_frame, &gain, &gain_e, offset, flags, &lastnz, target,
                                                   &n_encoded, &stop, sq_bits_no_stop, sq_bits, opt, 0, hmp);
    arrow(); put1("ret", ret); put1("gain", gain); put1("gain_e", gain_e); put1("lastnz", lastnz); put1("n_encoded", n_encoded);
    put1("stop", stop); put16("xq", xq, l_frame); end_line();
}

static void case_quantize_gain(void)
{
    static const int ns[] = {160, 256, 320, 400, 512, 640, 800, 960, 1024, 1200};
    int n = ns[next_random() % 10];
    Word16 gain = (Word16)random_range(2000, 32767), gain_e = (Word16)random_range(-10, 10), q = -1;
    put1("n", n); put1("gain", gain); put1("gain_e", gain_e);
    QuantizeGain((Word16)n, &gain, &gain_e, &q);
    arrow(); put1("gain", gain); put1("gain_e", gain_e); put1("q", q); end_line();
}

static void case_noise_factor(void)
{
    Word32 x_orig[800], sq_q[800];
    static const int widths[] = {3, 8, 8, 8, 16, 5, 2, 12};
    int l_frame = lengths[next_random() % 7];
    int width = widths[next_random() % 8];
    int first = (next_random() & 1) ? l_frame / 6 : l_frame / 8;
    int lowpass = random_range(first + width + 4, l_frame);
    Word16 x_orig_e = (Word16)random_range(0, 20), gain = (Word16)random_range(500, 32767), gain_e = (Word16)random_range(-2, 4);
    Word16 tilt = (Word16)random_range(0, 32767), fac = -1, qfac = -1;
    int density = random_range(1, 12);
    memset(x_orig, 0, sizeof(x_orig)); memset(sq_q, 0, sizeof(sq_q));
    random_spectrum(x_orig, l_frame);
    for (int i = 0; i < l_frame; i++) if (random_range(0, density) == 0) sq_q[i] = (Word32)random_range(-6, 6) << 11;
    put1("l_frame", l_frame); put1("width", width); put1("first", first); put1("lowpass", lowpass); put1("x_orig_e", x_orig_e);
    put1("gain", gain); put1("gain_e", gain_e); put1("tilt", tilt); put32("x_orig", x_orig, 800); put32("sq_q", sq_q, 800);
    tcx_noise_factor(x_orig, x_orig_e, sq_q, (Word16)first, (Word16)lowpass, (Word16)width, (Word16)l_frame, gain, gain_e, tilt, &fac, &qfac);
    arrow(); put1("fac", fac); put1("qfac", qfac); end_line();
}

static void case_res_q_gain(void)
{
    Word16 gain = (Word16)random_range(2000, 32767), gain_e = (Word16)random_range(-2, 4), sq = (Word16)random_range(1000, 32767);
    Word16 sq_e = (Word16)random_range(-2, 4), target = (Word16)random_range(0, 5), prm[8];
    memset(prm, 0, sizeof(prm));
    put1("gain", gain); put1("gain_e", gain_e); put1("sq", sq); put1("sq_e", sq_e); put1("target", target);
    Word16 bits = tcx_res_Q_gain(sq, sq_e, &gain, &gain_e, prm, target);
    arrow(); put1("bits", bits); put1("gain", gain); put1("gain_e", gain_e); put16("prm", prm, 3); end_line();
}

static void res_q_inputs(Word32 *x_orig, Word32 *x_q, Word16 *x_fac, Word16 *signs, int l_frame, Word16 *x_orig_e, Word16 *x_q_e, Word16 *gain, Word16 *gain_e)
{
    *x_q_e = 20;
    *gain = (Word16)random_range(4000, 32767);
    *gain_e = (Word16)random_range(0, 4);
    *x_orig_e = (Word16)(*x_q_e + *gain_e + random_range(-2, 2));
    int density = random_range(1, 8);
    for (int i = 0; i < l_frame; i++) {
        Word32 q = (random_range(0, density) == 0) ? (Word32)random_range(-9, 9) : 0;
        x_q[i] = q << 11;
        x_orig[i] = (Word32)(((long long)x_q[i] * *gain) >> 15) + (Word32)random_range(-2000, 2000) * random_range(1, 300);
        x_fac[i] = (Word16)((next_random() & 1) ? 0x4000 : random_range(0x1000, 0x4000));
        signs[i] = (Word16)(x_orig[i] < 0);
    }
}

static void case_res_q_spec(void)
{
    Word32 x_orig[800], x_q[800];
    Word16 x_fac[800], signs[800], prm[200], x_orig_e, x_q_e, gain, gain_e;
    int l_frame = lengths[next_random() % 7];
    Word16 target = (Word16)random_range(2, 140), bits = (Word16)random_range(0, 3), round_fac = (Word16)((next_random() & 1) ? 12288 : random_range(0, 32767));
    int with_fac = next_random() & 1;
    res_q_inputs(x_orig, x_q, x_fac, signs, l_frame, &x_orig_e, &x_q_e, &gain, &gain_e);
    if (with_fac) { for (int i = 0; i < l_frame / 6; i++) x_fac[i] = (Word16)random_range(0x1000, 0x4000); }
    memset(prm, 0x77, sizeof(prm));
    put1("l_frame", l_frame); put1("x_orig_e", x_orig_e); put1("x_q_e", x_q_e); put1("gain", gain); put1("gain_e", gain_e);
    put1("target", target); put1("bits", bits); put1("round", round_fac); put1("with_fac", with_fac);
    put32("x_orig", x_orig, l_frame); put32("x_q", x_q, l_frame); put16("x_fac", x_fac, l_frame);
    Word16 ret = tcx_res_Q_spec(x_orig, x_orig_e, x_q, x_q_e, (Word16)l_frame, gain, gain_e, prm, target, bits, round_fac, with_fac ? x_fac : NULL);
    arrow(); put1("ret", ret); put32("x_q", x_q, l_frame); put16("prm", prm, NPRM_RESQ); end_line();
}

static void case_ari_res_q_spec(void)
{
    Word32 x_orig[800], x_q[800];
    Word16 x_fac[800], signs[800], prm[200], x_orig_e, x_q_e, gain, gain_e;
    int l_frame = lengths[next_random() % 7];
    Word16 target = (Word16)random_range(2, 140), bits = (Word16)random_range(0, 3), deadzone = (Word16)((next_random() & 1) ? 12288 : random_range(0, 32767));
    res_q_inputs(x_orig, x_q, x_fac, signs, l_frame, &x_orig_e, &x_q_e, &gain, &gain_e);
    memset(prm, 0x77, sizeof(prm));
    put1("l_frame", l_frame); put1("x_orig_e", x_orig_e); put1("x_q_e", x_q_e); put1("gain", gain); put1("gain_e", gain_e);
    put1("target", target); put1("bits", bits); put1("deadzone", deadzone);
    put32("x_orig", x_orig, l_frame); put32("x_q", x_q, l_frame); put16("x_fac", x_fac, l_frame); put16("signs", signs, l_frame);
    Word16 ret = tcx_ari_res_Q_spec(x_orig, x_orig_e, signs, x_q, x_q_e, (Word16)l_frame, gain, gain_e, prm, target, bits, deadzone, x_fac);
    arrow(); put1("ret", ret); put32("x_q", x_q, l_frame); put16("prm", prm, bits > NPRM_RESQ ? bits : NPRM_RESQ); end_line();
}


static void case_hb_autocorr(void)
{
    TCX_config cfg;
    static Word16 speech[2400];
    Word32 r[20];
    int l_frame = (next_random() & 1) ? 256 : 320;
    Word16 fscale = (Word16)(l_frame == 256 ? 512 : 640);
    static const Word16 lefts[] = {-2, 0, 2, 3}, rights[] = {0, 2, 3};
    Word16 left = lefts[next_random() % 4], right = rights[next_random() % 3], m = (Word16)random_range(1, 16);
    int magnitude = 1 << random_range(4, 15);
    memset(&cfg, 0, sizeof(cfg));
    init_TCX_config(&cfg, (Word16)l_frame, fscale, (Word16)l_frame, fscale);
    cfg.tcx_offset = shr(cfg.tcx_mdct_window_delay, 1);
    cfg.tcx_offsetFB = shr(cfg.tcx_mdct_window_delayFB, 1);
    if (magnitude > 32767) magnitude = 32767;
    random_signal(speech, 2400, magnitude);
    if (next_random() % 5 == 0) for (int i = 0; i < 2400; i++) speech[i] = (Word16)((next_random() & 1) ? 32767 : -32768);
    memset(r, 0, sizeof(r));
    put1("l_frame", l_frame); put1("fscale", fscale); put1("left", left); put1("right", right); put1("m", m);
    put16("speech", speech, 2400);
    HBAutocorrelation(&cfg, left, right, speech + 700, (Word16)l_frame, r, m);
    arrow(); put32("r", r, m + 1); end_line();
}

static void case_mdct_classifier(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    Word16 y[256];
    Word32 ener[64];
    Word16 vad = (Word16)(next_random() & 1), exp = (Word16)random_range(-25, 0);
    static const Word32 rates[] = {32000, 24400, 13200};
    static const Word16 cores[] = {1, 3, 0, 1, 3};
    int style = random_range(0, 2);
    st->total_brate_fx = rates[next_random() % 3];
    st->clas_sec_old_fx = (Word16)random_range(0, 3 << 13);
    st->clas_final_old_fx = cores[next_random() % 5];
    st->last_gain1 = (Word32)random_range(0, 1 << 24) << random_range(0, 6);
    st->last_gain2 = (Word32)random_range(0, 1 << 24) << random_range(0, 6);
    st->last_enerBuffer_exp = (Word16)random_range(-25, 0);
    st->mdct_sw_enable = (Word16)random_range(1, 2);
    st->flag_noisy_speech_snr = (Word8)(next_random() & 1);
    for (int i = 0; i < 256; i++) {
        if (style == 0) y[i] = (Word16)random_range(-20000, 20000);
        else if (style == 1) y[i] = (Word16)(i % random_range(4, 12) == 0 ? random_range(-30000, 30000) : random_range(-500, 500));
        else y[i] = (Word16)(random_range(0, 7) == 0 ? random_range(-30000, 30000) : random_range(-60, 60));
    }
    for (int i = 0; i < 64; i++) ener[i] = (Word32)random_range(0, 1 << 20) << random_range(0, 8);
    if (next_random() & 1) for (int i = 0; i < 64; i++) ener[i] = ener[i] / (1 + (i % 7));
    put1("brate", st->total_brate_fx); put1("clas_sec_old", st->clas_sec_old_fx); put1("clas_final_old", st->clas_final_old_fx);
    put1("last_gain1", st->last_gain1); put1("last_gain2", st->last_gain2); put1("last_exp", st->last_enerBuffer_exp);
    put1("sw", st->mdct_sw_enable); put1("noisy", st->flag_noisy_speech_snr); put1("vad", vad); put1("exp", exp);
    put16("y", y, 256); put32("ener", ener, 64);
    Word16 clas = mdct_classifier_fx(y, st, vad, ener, exp);
    arrow(); put1("clas", clas); put1("clas_sec_old", st->clas_sec_old_fx); put1("clas_final_old", st->clas_final_old_fx);
    put1("last_gain1", st->last_gain1); put1("last_gain2", st->last_gain2); put1("last_exp", st->last_enerBuffer_exp);
    end_line();
    free(st);
}

static void case_shape_spectrum(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    Word32 spectrum[1200];
    Word16 a[M + 1], gainlpc[FDNS_NPTS], gainlpc_e[FDNS_NPTS];
    static const int frames[] = {256, 320};
    static const Word32 rates[] = {13200, 13200, 9600, 9600, 16400, 7200, 24400};
    int l_frame = frames[next_random() & 1];
    int selector = random_range(0, 2);
    int l_spec = selector == 0 ? l_frame : selector == 1 ? 400 : 640;
    int low_scale = random_range(12, 26);
    int inject = next_random() % 4 != 0;
    Word32 low_max = 0;
    Word16 pf_use_tns = (Word16)(next_random() & 1);
    memset(spectrum, 0, sizeof(spectrum));
    memset(gainlpc, 0, sizeof(gainlpc)); memset(gainlpc_e, 0, sizeof(gainlpc_e));
    Carry = 0;
    a[0] = 4096;
    for (int i = 1; i <= M; i++) a[i] = (Word16)random_range(-700, 700);
    st->gamma = (Word16)((next_random() & 1) ? 32440 : random_range(20000, 32767));
    st->enableTcxLpc = (Word8)(next_random() & 1);
    st->last_core_fx = (Word16)(next_random() & 1);
    /* the encoder's values: the window delay / 2 and the transition length lfacNext = offset - L_frame / 4 */
    st->tcx_cfg.tcx_offset = (Word16)(l_frame == 256 ? 40 : 50);
    st->tcx_cfg.tcx_coded_lines = (Word16)l_spec;
    st->tcx_cfg.lfacNext = (Word16)(st->tcx_cfg.tcx_offset - l_frame / 4);
    st->total_brate_fx = rates[next_random() % 7];
    st->rf_mode = (Word16)(random_range(0, 5) == 0);
    st->bwidth_fx = (Word16)((next_random() & 1) ? SWB : random_range(0, 3));
    st->tcxonly = 0; st->tcxltp = (Word8)(next_random() & 1); st->tcxltp_gain = (Word16)random_range(0, 20000);
    st->tcx_lpc_shaped_ari = (Word16)(random_range(0, 3) == 0);
    st->noiseTiltFactor = (Word16)random_range(0, 32767);
    for (int i = 0; i < l_spec; i++) {
        Word32 mag = (Word32)random_range(1, 1 << 12) << (low_scale - 12 + (i >= l_frame ? random_range(-6, -2) : 0));
        spectrum[i] = (next_random() & 1) ? mag : -mag;
        if (i < l_frame && (mag < 0 ? -mag : mag) > low_max) low_max = mag < 0 ? -mag : mag;
    }
    if (inject && l_spec > l_frame) {
        int pos = random_range(l_frame, l_spec - 1);
        long long peak = (long long)low_max * random_range(4, 60);
        spectrum[pos] = (Word32)(peak > 0x3fffffff ? 0x3fffffff : peak);
    }
    put1("l_frame", l_frame); put1("l_spec", l_spec); put16("a", a, M + 1); put1("gamma", st->gamma); put1("enable_tcx_lpc", st->enableTcxLpc);
    put1("last_core", st->last_core_fx); put1("tcx_offset", st->tcx_cfg.tcx_offset); put1("coded_lines", st->tcx_cfg.tcx_coded_lines);
    put1("lfac_next", st->tcx_cfg.lfacNext); put1("brate", st->total_brate_fx); put1("rf_mode", st->rf_mode); put1("bwidth", st->bwidth_fx);
    put1("tcxltp", st->tcxltp); put1("tcxltp_gain", st->tcxltp_gain); put1("ari", st->tcx_lpc_shaped_ari); put1("tilt", st->noiseTiltFactor);
    put1("pf_use_tns", pf_use_tns); put32("spectrum", spectrum, l_spec);
    ShapeSpectrum(&st->tcx_cfg, a, gainlpc, gainlpc_e, (Word16)l_frame, (Word16)l_spec, spectrum, (Word8)pf_use_tns, st);
    arrow(); put16("gainlpc", gainlpc, FDNS_NPTS); put16("gainlpc_e", gainlpc_e, FDNS_NPTS); put32("spectrum", spectrum, l_spec);
    put1("tilt", st->noiseTiltFactor); put1("carry", Carry); end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "noise_measure")) case_noise_measure();
        else if (!strcmp(argv[2], "lowpass")) case_lowpass();
        else if (!strcmp(argv[2], "attenuate_nb")) case_attenuate_nb();
        else if (!strcmp(argv[2], "psych")) case_psych();
        else if (!strcmp(argv[2], "sq_gain")) case_sq_gain();
        else if (!strcmp(argv[2], "scalar_quant")) case_scalar_quant();
        else if (!strcmp(argv[2], "rateloop")) case_rateloop();
        else if (!strcmp(argv[2], "quantize_gain")) case_quantize_gain();
        else if (!strcmp(argv[2], "noise_factor")) case_noise_factor();
        else if (!strcmp(argv[2], "res_q_gain")) case_res_q_gain();
        else if (!strcmp(argv[2], "res_q_spec")) case_res_q_spec();
        else if (!strcmp(argv[2], "ari_res_q_spec")) case_ari_res_q_spec();
        else if (!strcmp(argv[2], "hb_autocorr")) case_hb_autocorr();
        else if (!strcmp(argv[2], "shape_spectrum")) case_shape_spectrum();
        else if (!strcmp(argv[2], "mdct_classifier")) case_mdct_classifier();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
