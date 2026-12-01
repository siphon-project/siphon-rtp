/* Function-level oracle for the lpc bundle's functions on synthetic, in-domain inputs, to complement
 * the captured calls of fn_enc_lpc_capture (which proves them on what the encoder produces): the
 * static functions of lib_com/lpc_tools_fx.c and lib_enc/isf_enc_amr_wb_fx.c (spec2isf, VQ_stage1_fx,
 * sub_VQ_fx), the branches a real AMR-WB IO run never takes (DTX hangover smoothing in
 * calc_residu_fx, lpcRep != 0 in E_LPC_a_lsf_isf_conversion) and the corners of the pure functions
 * (the impulse response rescale of find_targets_fx, every lag window strength).
 *
 *   corpus sub_vq COUNT SEED | vq_stage1 | spec2isf | gp_clip | adapt_lag_wind | weight_a_subfr
 *          | corr_xh | updt_tar | est_tilt2 | find_targets | a_lsf_isf | calc_residu
 */
#include <math.h>
#include <setjmp.h>
#include <signal.h>

#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "../../c-code/lib_com/lpc_tools_fx.c"
#include "../../c-code/lib_enc/isf_enc_amr_wb_fx.c"

#define MAX_DIM 5
#define MAX_DICO 16

/* A random vector of `n` Word16 around a value that does not saturate the distance sums. */
static void random_vector(Word16 *x, int n, int magnitude)
{
    for (int i = 0; i < n; i++) x[i] = (Word16)random_range(-magnitude, magnitude);
}

static void case_sub_vq(void)
{
    Word16 dico[MAX_DIM * MAX_DICO], x[MAX_DIM], x_out[MAX_DIM];
    int dim = random_range(2, MAX_DIM), size = random_range(1, MAX_DICO);
    int magnitude = (next_random() & 3) ? 3000 : 32767;
    Word32 distance;
    random_vector(dico, dim * size, magnitude);
    random_vector(x, dim, magnitude);
    /* duplicate vectors make ties, which the search resolves to the first */
    if (size > 2 && (next_random() & 1)) memcpy(dico + dim, dico, dim * sizeof(Word16));
    memcpy(x_out, x, sizeof(x));
    Word16 index = sub_VQ_fx(x_out, dico, (Word16)dim, (Word16)size, &distance);
    put16("x", x, dim); put16("dico", dico, dim * size); put1("dim", dim); put1("size", size);
    arrow();
    put1("index", index); put16("x_out", x_out, dim); put32("distance", &distance, 1);
    end_line();
}

static void case_vq_stage1(void)
{
    Word16 dico[MAX_DIM * MAX_DICO], x[MAX_DIM], index[4];
    int dim = random_range(1, MAX_DIM), size = random_range(1, MAX_DICO), surv = random_range(1, 4);
    int magnitude = (next_random() & 3) ? 3000 : 32767;
    random_vector(dico, dim * size, magnitude);
    random_vector(x, dim, magnitude);
    if (size > 2 && (next_random() & 1)) memcpy(dico + dim, dico, dim * sizeof(Word16));
    memset(index, 0x55, sizeof(index));
    VQ_stage1_fx(x, dico, (Word16)dim, (Word16)size, index, (Word16)surv);
    put16("x", x, dim); put16("dico", dico, dim * size); put1("dim", dim); put1("size", size); put1("surv", surv);
    arrow();
    put16("index", index, surv);
    end_line();
}

/* A spectrum with sign changes spread over the bins, as the FFT of the LP polynomial gives:
 * a random walk with a restoring pull, so it crosses zero often (some cases get fewer than 16
 * crossings in all, which takes the fallback to the old ISFs). */
static void random_spectrum(Word16 *spec, int length, int crossings)
{
    int value = random_range(-20000, 20000);
    int sign = value >= 0 ? 1 : -1;
    int period = crossings > 0 ? 128 / crossings : 1000;
    for (int i = 0; i < length; i++) {
        if (i % period == 0 && i) sign = -sign;
        value = sign * random_range(200, 15000);
        spec[i] = (Word16)value;
    }
    if (spec[0] == 0) spec[0] = 1;
}

static void case_spec2isf(void)
{
    Word16 real[130], imag[130], lsf[16], old_lsf[16], real_in[130], imag_in[130];
    memset(real, 0, sizeof(real));
    memset(imag, 0, sizeof(imag));
    /* 30..40 crossings in the pair makes the 16 ISFs; a quarter of the cases have fewer */
    int crossings = (next_random() & 3) ? random_range(36, 64) : random_range(4, 28);
    random_spectrum(real, 128, crossings);
    random_spectrum(imag, 128, crossings);
    real[128] = 0;                                /* RealOut[128] = 0 */
    imag[128] = (Word16)random_range(-3000, 3000); /* ImagOut[128] */
    for (int i = 0; i < 16; i++) { old_lsf[i] = (Word16)(400 * (i + 1)); lsf[i] = 0x2a2a; }
    memcpy(real_in, real, sizeof(real));
    memcpy(imag_in, imag, sizeof(imag));
    spec2isf(real, imag, 128, lsf, old_lsf);
    put16("real", real_in, 129); put16("imag", imag_in, 129); put16("old_lsf", old_lsf, 16);
    arrow();
    put16("lsf", lsf, 16); put16("real_out", real, 129); put16("imag_out", imag, 129);
    end_line();
}

static void case_gp_clip(void)
{
    static const Word32 rates[] = {6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850, 1750, 13200};
    Word16 isf[16], mem[6];
    Word32 rate = rates[next_random() % (sizeof(rates) / sizeof(rates[0]))];
    int opt = next_random() & 1, value = 100;
    for (int i = 0; i < 16; i++) { value += random_range(((next_random() & 3) ? 20 : 0), 700); isf[i] = (Word16)value; }
    mem[0] = (Word16)random_range(0, 400);
    for (int i = 1; i < 6; i++) mem[i] = (Word16)random_range(-16384, 16383);
    put32("rate", &rate, 1); put16("isf", isf, 16); put16("mem", mem, 6); put1("opt", opt);
    gp_clip_test_isf_fx(rate, isf, mem, (Word16)opt);
    arrow();
    put16("mem_out", mem, 6);
    end_line();
}

static void case_adapt_lag_wind(void)
{
    static const Word32 rates[] = {12800, 12800, 16000, 25600, 32000};
    Word16 r_h[17], r_l[17], r_h_in[17], r_l_in[17];
    Word32 sr = rates[next_random() % (sizeof(rates) / sizeof(rates[0]))];
    int top = random_range(20, 290), tnc = (next_random() & 3) ? random_range(0, 32767) : random16();
    if (next_random() & 3) { top = (int)((next_random() & 1) ? random_range(76, 84) : random_range(156, 164)); }
    for (int i = 0; i < 17; i++) { r_h[i] = random16(); r_l[i] = (Word16)random_range(-16384, 16383); }
    memcpy(r_h_in, r_h, sizeof(r_h)); memcpy(r_l_in, r_l, sizeof(r_l));
    adapt_lag_wind(r_h, r_l, 16, (Word16)top, (Word16)tnc, sr);
    put16("r_h", r_h_in, 17); put16("r_l", r_l_in, 17); put1("top", top); put1("tnc", tnc); put32("sr", &sr, 1);
    arrow();
    put16("r_h_out", r_h, 17); put16("r_l_out", r_l, 17);
    end_line();
}

/* A stable order-16 A(z) from random reflection coefficients (the step-up recursion in doubles; the
 * harness only needs the Word16 result), scaled like the encoder's adaptively scaled filters: the
 * largest power of two that keeps every coefficient inside Word16, at most a[0] = 16384. */
static void random_lpc(Word16 *a, double strongest)
{
    double work[17], next[17];
    work[0] = 1.0;
    for (int i = 1; i < 17; i++) work[i] = 0.0;
    for (int m = 1; m <= 16; m++) {
        double k = ((double)random_range(-10000, 10000) / 10000.0) * strongest;
        for (int i = 1; i < m; i++) next[i] = work[i] + k * work[m - i];
        for (int i = 1; i < m; i++) work[i] = next[i];
        work[m] = k;
    }
    double peak = 1.0;
    for (int i = 1; i < 17; i++) if (fabs(work[i]) > peak) peak = fabs(work[i]);
    int scale = 16384;
    while (scale > 1024 && peak * scale > 32767.0) scale >>= 1;
    for (int i = 0; i < 17; i++) {
        double v = work[i] * scale;
        a[i] = (Word16)(v > 32767.0 ? 32767 : v < -32768.0 ? -32768 : (int)floor(v + 0.5));
    }
}

static void case_weight_a_subfr(void)
{
    Word16 a[5 * 17], aw[5 * 17];
    int nb = (next_random() & 1) ? 4 : 5, gamma = random_range(0, 32767);
    for (int k = 0; k < nb; k++) random_lpc(a + k * 17, (next_random() & 7) ? 0.9 : 0.999);
    weight_a_subfr_fx((Word16)nb, a, aw, (Word16)gamma, 16);
    put16("a", a, nb * 17); put1("nb", nb); put1("gamma", gamma);
    arrow();
    put16("aw", aw, nb * 17);
    end_line();
}

static void random_target(Word16 *x, int n)
{
    int magnitude = (next_random() & 3) ? random_range(100, 6000) : random_range(6000, 32767);
    if (next_random() & 1) random_signal(x, n, magnitude);
    else random_vector(x, n, magnitude);
}

static void case_corr_xh(void)
{
    Word16 x[L_SUBFR], h[L_SUBFR], dn[L_SUBFR];
    random_target(x, L_SUBFR);
    random_target(h, L_SUBFR);
    if (next_random() % 11 == 0) memset(x, 0, sizeof(x));
    corr_xh_fx(x, dn, h);
    put16("x", x, L_SUBFR); put16("h", h, L_SUBFR);
    arrow();
    put16("dn", dn, L_SUBFR);
    end_line();
}

static void case_updt_tar(void)
{
    Word16 x[L_SUBFR], y[L_SUBFR], x2[L_SUBFR];
    int gain = (next_random() & 3) ? random_range(0, 20000) : random16(), alias = next_random() & 1;
    random_target(x, L_SUBFR);
    random_target(y, L_SUBFR);
    put16("x", x, L_SUBFR); put16("y", y, L_SUBFR); put1("gain", gain); put1("alias", alias);
    if (alias) { memcpy(x2, x, sizeof(x)); updt_tar_fx(x2, x2, y, (Word16)gain, L_SUBFR); }
    else updt_tar_fx(x, x2, y, (Word16)gain, L_SUBFR);
    arrow();
    put16("x2", x2, L_SUBFR);
    end_line();
}

static void case_est_tilt2(void)
{
    Word16 exc[L_SUBFR], code[L_SUBFR], voice_fac = 0x2a2a, tilt;
    int gain_pit = (next_random() & 3) ? random_range(0, 20000) : random16();
    int q_exc = random_range(-4, 5);
    Word32 gain_code = (Word32)(next_random() & 0x3fffffff);
    if (next_random() % 9 == 0) gain_code = 0;
    random_target(exc, L_SUBFR);
    random_target(code, L_SUBFR);
    if (next_random() % 13 == 0) memset(code, 0, sizeof(code));
    tilt = Est_tilt2(exc, (Word16)gain_pit, code, gain_code, &voice_fac, (Word16)q_exc);
    put16("exc", exc, L_SUBFR); put16("code", code, L_SUBFR); put1("gain_pit", gain_pit);
    put32("gain_code", &gain_code, 1); put1("q_exc", q_exc);
    arrow();
    put1("voice_fac", voice_fac); put1("tilt", tilt);
    end_line();
}

static void case_find_targets(void)
{
    Word16 speech[L_SUBFR * 5 + M], res[L_SUBFR * 5], mem_syn[M], aq[17], ap[17], aq_frame[4 * 17];
    Word16 xn[L_SUBFR], cn[L_SUBFR], h1[L_SUBFR], mem_w0;
    int i_subfr = 64 * random_range(0, 3), has_cn = next_random() & 1;
    int tilt_fac = (next_random() & 1) ? 22282 : (int)random_range(0, 32767);
    double strongest = (next_random() & 3) ? 0.95 : 0.9995;
    random_lpc(aq, strongest);
    /* Ap: the bandwidth expanded filter, as the encoder passes it (gamma 0.92) */
    {
        Word16 unweighted[17];
        random_lpc(unweighted, strongest);
        weight_a_fx(unweighted, ap, 30147, 16);
        if (next_random() & 1) weight_a_fx(aq, ap, 30147, 16);
    }
    (void)aq_frame;
    random_signal(speech, sizeof(speech) / sizeof(speech[0]), random_range(500, 12000));
    random_signal(res, sizeof(res) / sizeof(res[0]), random_range(500, 12000));
    random_vector(mem_syn, M, random_range(100, 8000));
    mem_w0 = (Word16)random_range(-8000, 8000);
    {
        Word16 mem_w0_in = mem_w0, speech_in[M];
        memcpy(speech_in, speech + i_subfr, sizeof(speech_in));
        Overflow = 0;
        find_targets_fx(speech + M, mem_syn, (Word16)i_subfr, &mem_w0, aq, res, L_SUBFR, ap, (Word16)tilt_fac,
                        xn, has_cn ? cn : NULL, h1);
        put16("speech", speech_in, M); put16("mem_syn", mem_syn, M); put1("i_subfr", i_subfr);
        put1("mem_w0", mem_w0_in); put16("p_aq", aq, 17); put16("res", res + i_subfr, L_SUBFR); put16("ap", ap, 17);
        put1("l_subfr", L_SUBFR); put1("tilt_fac", tilt_fac); put1("has_cn", has_cn);
        arrow();
        put1("mem_w0_out", mem_w0); put16("xn", xn, L_SUBFR);
        if (has_cn) put16("cn", cn, L_SUBFR);
        put16("h1", h1, L_SUBFR);
        put1("overflow", Overflow != 0);
    }
    end_line();
}

/* lpcRep != 0 has no caller in the reference: for a filter the transform finds no zero crossings in,
 * spec2isf runs off the end of its buffers (undefined behaviour). Those cases are detected by the
 * fault and left out, and counted on stderr. */
static sigjmp_buf lsf_fault;
static void lsf_fault_handler(int signal_number) { (void)signal_number; siglongjmp(lsf_fault, 1); }
static long skipped_rep_cases, skipped_plain_cases;

static int case_a_lsf_isf(void)
{
    Word16 lpc[17], lsf[16], old_lsf[16];
    int rep = next_random() % 3 == 0;
    random_lpc(lpc, (next_random() & 3) ? 0.97 : 0.9995);
    for (int i = 0; i < 16; i++) { old_lsf[i] = (Word16)(400 * (i + 1)); lsf[i] = 0x2a2a; }
    signal(SIGSEGV, lsf_fault_handler);
    if (sigsetjmp(lsf_fault, 1)) { if (rep) skipped_rep_cases++; else skipped_plain_cases++; return 0; }
    E_LPC_a_lsf_isf_conversion(lpc, lsf, old_lsf, 16, (Word8)rep);
    signal(SIGSEGV, SIG_DFL);
    put16("lpc", lpc, 17); put16("old_lsf", old_lsf, 16); put1("order", 16); put1("rep", rep);
    arrow();
    put16("lsf", lsf, 16);
    end_line();
    return 1;
}

static void case_calc_residu(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    Word16 speech[M + L_FRAME16k], res[L_FRAME16k], p_aq[NB_SUBFR16k * 17];
    int l_frame = (next_random() & 3) ? L_FRAME : L_FRAME16k, subframes = l_frame / L_SUBFR;
    int hover = next_random() & 1, vad_flag_dtx = next_random() & 1, burst_in;
    st->L_frame_fx = (Word16)l_frame;
    st->Opt_DTX_ON_fx = (Word16)(next_random() & 1);
    st->burst_ho_cnt_fx = (Word16)random_range(0, HO_HIST_SIZE);
    st->bwidth_fx = (Word16)random_range(NB, SWB);
    st->CNG_mode_fx = (Word16)((next_random() & 3) ? random_range(0, 5) : -1);
    burst_in = st->burst_ho_cnt_fx;
    random_signal(speech, M + l_frame, random_range(500, 12000));
    for (int k = 0; k < subframes; k++) random_lpc(p_aq + k * 17, 0.97);
    put16("speech", speech, M + l_frame); put16("p_aq", p_aq, subframes * 17);
    put1("l_frame", l_frame); put1("opt_dtx_on", st->Opt_DTX_ON_fx); put1("burst_ho_cnt", burst_in);
    put1("bwidth", st->bwidth_fx); put1("cng_mode", st->CNG_mode_fx); put1("hover", hover); put1("vad_flag_dtx", vad_flag_dtx);
    calc_residu_fx(st, speech + M, res, p_aq, (Word16)hover, (Word16)vad_flag_dtx);
    arrow();
    put16("res", res, l_frame); put1("burst_ho_cnt_out", st->burst_ho_cnt_fx);
    end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    const char *function = argv[2];
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(function, "a_lsf_isf")) { i -= !case_a_lsf_isf(); continue; }
        if (!strcmp(function, "sub_vq")) case_sub_vq();
        else if (!strcmp(function, "vq_stage1")) case_vq_stage1();
        else if (!strcmp(function, "spec2isf")) case_spec2isf();
        else if (!strcmp(function, "gp_clip")) case_gp_clip();
        else if (!strcmp(function, "adapt_lag_wind")) case_adapt_lag_wind();
        else if (!strcmp(function, "weight_a_subfr")) case_weight_a_subfr();
        else if (!strcmp(function, "corr_xh")) case_corr_xh();
        else if (!strcmp(function, "updt_tar")) case_updt_tar();
        else if (!strcmp(function, "est_tilt2")) case_est_tilt2();
        else if (!strcmp(function, "find_targets")) case_find_targets();
        else if (!strcmp(function, "calc_residu")) case_calc_residu();
        else { fprintf(stderr, "unknown function %s\n", function); return 2; }
    }
    if (skipped_rep_cases || skipped_plain_cases)
        fprintf(stderr, "skipped %ld lpcRep and %ld plain cases the transform finds no crossings in\n", skipped_rep_cases, skipped_plain_cases);
    return 0;
}
