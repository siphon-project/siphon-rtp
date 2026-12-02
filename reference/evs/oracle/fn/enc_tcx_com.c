/* Function-level oracle for the lib_com functions the TCX encoder bundle ports:
 * lib_com/basop_util.c (divide3216, normalize16), lib_com/tcx_utils.c (tcx_get_gain),
 * lib_com/tcx_ltp.c (predict_signal), lib_com/guided_plc_util.c (getLookAheadResSig,
 * updateLSFForConcealment, getConcealedLSF, getConcealedLP).
 *
 *   fn_enc_tcx_com corpus FUNCTION COUNT SEED
 */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "stat_enc_fx.h"

static void case_divide3216(void)
{
    Word32 x = random32();
    Word16 y = random16();
    if (next_random() % 3 == 0) { x = (Word32)random_range(-100000, 100000) << random_range(0, 14); }
    put1("x", x); put1("y", y);
    arrow(); put1("z", divide3216(x, y)); end_line();
}

static void case_normalize16(void)
{
    Word16 mantissa = random16(), exponent = (Word16)random_range(-20, 40);
    put1("mantissa", mantissa); put1("exponent", exponent);
    Word16 z = normalize16(mantissa, &exponent);
    arrow(); put1("z", z); put1("exponent", exponent); end_line();
}

static void random_spectrum(Word32 *x, int n)
{
    int mode = random_range(0, 3), shift = random_range(0, 14);
    for (int i = 0; i < n; i++) {
        if (mode == 0) x[i] = random32();
        else if (mode == 1) x[i] = (Word32)random_range(-100000, 100000) << shift;
        else if (mode == 2) x[i] = (Word32)random_range(-3, 3) << (shift + 10);
        else x[i] = (i % 7 == 0) ? (Word32)random_range(-20000, 20000) << shift : 0;
    }
}

static void case_tcx_get_gain(void)
{
    Word32 x[640], y[640], en_y = -1;
    Word16 n = (Word16)random_range(1, 640), x_e = (Word16)random_range(0, 20), y_e = (Word16)random_range(0, 20);
    Word16 gain = -1, gain_e = -1, en_y_e = -1;
    int want_energy = next_random() % 4 != 0;
    random_spectrum(x, n);
    if (next_random() % 3 == 0) { for (int i = 0; i < n; i++) y[i] = x[i] / 3 + (Word32)random_range(-50, 50); }
    else random_spectrum(y, n);
    if (next_random() % 8 == 0) memset(y, 0, sizeof(y));
    put1("n", n); put1("x_e", x_e); put1("y_e", y_e); put1("want_energy", want_energy);
    put32("x", x, n); put32("y", y, n);
    tcx_get_gain(x, x_e, y, y_e, n, &gain, &gain_e, want_energy ? &en_y : NULL, want_energy ? &en_y_e : NULL);
    arrow(); put1("gain", gain); put1("gain_e", gain_e); put1("en_y", en_y); put1("en_y_e", en_y_e); end_line();
}

static void case_predict_signal(void)
{
    Word16 exc[700], out[256];
    Word16 frac_max = (next_random() & 1) ? 4 : 6;
    Word16 frac = (Word16)random_range(-(frac_max - 1), frac_max - 1);
    Word16 t0 = (Word16)random_range(17, 290), l_subfr = (Word16)random_range(1, 128);
    int at = 400;
    random_signal(exc, 700, random_range(1, 32767));
    memset(out, 0, sizeof(out));
    put1("t0", t0); put1("frac", frac); put1("frac_max", frac_max); put1("l_subfr", l_subfr); put16("exc", exc, 700);
    predict_signal(exc + at, out, t0, frac, frac_max, l_subfr);
    arrow(); put16("out", out, l_subfr); end_line();
}

static void case_look_ahead_res_sig(void)
{
    Word16 speech[16 + 5 * 64], a[5 * (M + 1)], res[5 * 64];
    Word16 l_frame = (next_random() & 1) ? L_FRAME : L_FRAME16k;
    Word16 num = (Word16)random_range(1, 2);
    random_signal(speech, 16 + 5 * 64, random_range(1, 20000));
    for (int s = 0; s < 5; s++) {
        a[s * (M + 1)] = 4096;
        for (int i = 1; i <= M; i++) a[s * (M + 1) + i] = (Word16)random_range(-3000, 3000);
    }
    memset(res, 0, sizeof(res));
    put1("l_frame", l_frame); put1("num", num); put16("speech", speech, 16 + 5 * 64); put16("a", a, 5 * (M + 1));
    getLookAheadResSig(speech + 16, a, res, l_frame, num);
    arrow(); put16("res", res, num * 64); end_line();
}

static void random_lsf14(Word16 *lsf, int top)
{
    int pos = 0;
    for (int i = 0; i < M; i++) {
        pos += random_range(20, 2 * top / M);
        if (pos >= top) pos = top - 1;
        lsf[i] = (Word16)pos;
    }
}

static void fill_plc(PLC_ENC_EVS *plc, int top)
{
    memset(plc, 0, sizeof(*plc));
    random_lsf14(plc->lsfold_14Q1, top);
    random_lsf14(plc->lsf_adaptive_mean_14Q1, top);
    random_lsf14(plc->lsfoldbfi0_14Q1, top);
    random_lsf14(plc->lsfoldbfi1_14Q1, top);
    for (int i = 0; i < M; i++) {
        plc->mem_MA_14Q1[i] = (Word16)random_range(-2000, 2000);
        plc->mem_AR[i] = (Word16)random_range(0, top);
        plc->lsf_con[i] = (Word16)random_range(0, top);
        plc->lspold_Q15[i] = (Word16)random_range(-32768, 32767);
    }
    plc->stab_fac_Q15 = (Word16)(next_random() % 4 ? random_range(0, 32767) : random16());
}

static void put_plc(const PLC_ENC_EVS *plc)
{
    put16("lsf_con", plc->lsf_con, M); put16("mem_ma", plc->mem_MA_14Q1, M); put16("mem_ar", plc->mem_AR, M);
    put16("lsf_adaptive_mean", plc->lsf_adaptive_mean_14Q1, M); put16("lsfoldbfi0", plc->lsfoldbfi0_14Q1, M);
    put16("lsfoldbfi1", plc->lsfoldbfi1_14Q1, M); put1("stab_fac", plc->stab_fac_Q15);
}

static void put_plc_in(const PLC_ENC_EVS *plc)
{
    put_plc(plc); put16("lsfold", plc->lsfold_14Q1, M); put16("lspold", plc->lspold_Q15, M);
}

static void case_update_lsf(void)
{
    PLC_ENC_EVS plc;
    Word16 lsf[M];
    fill_plc(&plc, 16384);
    random_lsf14(lsf, 16384);
    put_plc_in(&plc); put16("lsf", lsf, M);
    updateLSFForConcealment(&plc, lsf, M);
    arrow(); put_plc(&plc); end_line();
}

static void case_concealed(int with_lp)
{
    PLC_ENC_EVS plc;
    Word16 aq[5 * (M + 1)];
    Word16 l_frame = (next_random() & 1) ? L_FRAME : L_FRAME16k;
    int top = l_frame == L_FRAME ? 16384 : 20480;
    const Word16 *base = PlcGetLsfBase((Word16)(next_random() & 1), (Word16)(next_random() & 1), (Word32)(l_frame == L_FRAME ? 12800 : 16000));
    Word16 last_good = (Word16)random_range(0, 7);
    fill_plc(&plc, top);
    memset(aq, 0, sizeof(aq));
    put_plc_in(&plc); put1("l_frame", l_frame); put1("last_good", last_good); put16("lsf_base", base, M);
    if (with_lp) getConcealedLP(&plc, aq, base, last_good, l_frame);
    else getConcealedLSF(&plc, base, last_good, l_frame);
    arrow(); put_plc(&plc); if (with_lp) put16("aq", aq, (l_frame / 64) * (M + 1)); end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "divide3216")) case_divide3216();
        else if (!strcmp(argv[2], "normalize16")) case_normalize16();
        else if (!strcmp(argv[2], "tcx_get_gain")) case_tcx_get_gain();
        else if (!strcmp(argv[2], "predict_signal")) case_predict_signal();
        else if (!strcmp(argv[2], "look_ahead_res_sig")) case_look_ahead_res_sig();
        else if (!strcmp(argv[2], "update_lsf")) case_update_lsf();
        else if (!strcmp(argv[2], "concealed_lsf")) case_concealed(0);
        else if (!strcmp(argv[2], "concealed_lp")) case_concealed(1);
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
