/* Function-level oracle for the helpers of the ACELP frame-mode coders that real encoder runs reach
 * only partly (or not at all, below the rates of the conformance cases): Es_pred_enc_fx,
 * gain_quant_fx, gain_enc_gaus_fx, edyn_fx, gain_trans_enc_fx, cod_2pos_fx and the convolutions
 * and correlation of set_impulse_fx.c. The statics are reached by including their sources.
 * Inputs are drawn from the ranges the encoder feeds them. */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "rom_enc_fx.h"

#include "../../c-code/lib_enc/set_impulse_fx.c"
#include "../../c-code/lib_enc/gaus_enc_fx.c"
#include "../../c-code/lib_enc/gs_enc_fx.c"
#include "../../c-code/lib_enc/transition_enc_fx.c"

static Word32 random_log(int low_bits, int high_bits)
{
    int bits = random_range(low_bits, high_bits);
    return (Word32)(((Word32)1 << bits) + (Word32)(next_random() & (((Word32)1 << bits) - 1)));
}

static void case_es_pred(void)
{
    Word16 res[L_FRAME16k], voicing[3], es_pred, indice;
    Word16 no_ltp = (Word16)(next_random() % 4 == 0);
    Word16 nb_bits = no_ltp ? 4 : (Word16)random_range(3, 5);
    Word16 l_frame = (Word16)(next_random() & 1 ? L_FRAME : L_FRAME16k);
    Word16 q_new = (Word16)random_range(0, 7);
    random_signal(res, l_frame, (int)random_log(4, 14));
    if (next_random() % 8 == 0) for (int i = 0; i < l_frame; i++) res[i] = 0;
    voicing[0] = (Word16)random_range(-32768, 32767); voicing[1] = (Word16)random_range(-32768, 32767); voicing[2] = random16();
    put1("l_frame", l_frame); put16("res", res, l_frame); put16("voicing", voicing, 3); put1("nb_bits", nb_bits);
    put1("no_ltp", no_ltp); put1("q_new", q_new);
    Es_pred_enc_fx(&es_pred, &indice, l_frame, res, voicing, nb_bits, no_ltp, q_new);
    arrow(); put1("es_pred", es_pred); put1("indice", indice); end_line();
}

static void case_gain_quant(void)
{
    static const Word16 limits[][2] = {
        {LG10_G_CODE_MIN_TC192_Q14, LG10_G_CODE_MAX_TC192_Q13}, {LG10_G_CODE_MIN_TC_Q14, LG10_G_CODE_MAX_TC_Q13},
        {LG10_G_CODE_MIN_Q14, LG10_G_CODE_MAX_Q13}, {LG10_G_AVQ_MIN_Q14, LG10_G_AVQ_MAX_Q13},
        {LG10_G_AVQ_MIN_32kbps_Q14, LG10_G_AVQ_MAX_Q13}};
    int pick = (int)(next_random() % 5);
    Word32 gain = next_random() % 16 == 0 ? (Word32)random_range(-5, 40) : random_log(0, 30);
    Word16 bits = (Word16)random_range(1, 7), gain16, expg;
    Word16 index;
    put1("gain", gain); put1("c_min", limits[pick][0]); put1("c_max", limits[pick][1]); put1("bits", bits);
    index = gain_quant_fx(&gain, &gain16, limits[pick][0], limits[pick][1], bits, &expg);
    arrow(); put1("index", index); put1("gain16", gain16); put1("expg", expg); end_line();
}

static void case_gain_enc_gaus(void)
{
    Word32 gain = random_log(2, 30);
    Word16 bits = (Word16)random_range(1, 8), index;
    put1("gain", gain); put1("bits", bits);
    index = gain_enc_gaus_fx(&gain, bits, -7680, 28160, 19065);
    arrow(); put1("index", index); put1("gain", gain); end_line();
}

static void case_edyn(void)
{
    Word16 vec[16], qnew = (Word16)random_range(0, 7);
    random_signal(vec, 16, (int)random_log(0, 14));
    if (next_random() % 8 == 0) for (int i = 0; i < 16; i++) vec[i] = 0;
    put16("vec", vec, 16); put1("q_new", qnew);
    arrow(); put1("dyn", edyn_fx(vec, 16, qnew)); end_line();
}

static void case_cod_2pos(void)
{
    Word16 n = (Word16)(1 << random_range(1, 6)), ind1 = (Word16)random_range(0, n - 1), ind2 = (Word16)random_range(0, n - 1);
    Word16 sign1 = (Word16)(next_random() & 1 ? 32767 : -32768), sign2 = (Word16)(next_random() & 1 ? 32767 : -32768);
    put1("ind1", ind1); put1("ind2", ind2); put1("sign1", sign1); put1("sign2", sign2); put1("n", n);
    arrow(); put1("index", cod_2pos_fx(ind1, ind2, sign1, sign2, n)); end_line();
}

static void case_gain_trans_enc(void)
{
    Word16 exc[L_SUBFR], index, sign, qnew = (Word16)random_range(0, 8);
    Word32 gain = next_random() % 4 == 0 ? random32() >> random_range(8, 24) : (Word32)random_range(-70000, 70000);
    random_signal(exc, L_SUBFR, (int)random_log(4, 14));
    put1("gain", gain); put16("exc", exc, L_SUBFR); put1("q_new", qnew);
    gain_trans_enc_fx(gain, exc, &index, &sign, qnew);
    arrow(); put16("exc", exc, L_SUBFR); put1("index", index); put1("sign", sign); end_line();
}

static void case_convolve_tc(void)
{
    Word16 g[L_SUBFR], h[L_SUBFR], y[L_SUBFR];
    Word16 l1 = (Word16)random_range(1, L_IMPULSE), l2 = L_SUBFR;
    random_signal(g, L_SUBFR, (int)random_log(8, 15)); random_signal(h, L_SUBFR, (int)random_log(8, 15));
    for (int i = 0; i < L_SUBFR; i++) y[i] = 0x5a5a;
    put16("g", g, L_SUBFR); put16("h", h, L_SUBFR); put1("l1", l1); put1("l2", l2);
    convolve_tc_fx(g, h, y, l1, l2);
    arrow(); put16("y", y, L_SUBFR); end_line();
}

static void case_convolve_tc2(void)
{
    Word16 g[L_SUBFR], h[L_SUBFR], y[L_SUBFR];
    Word16 pos = (Word16)random_range(0, L_SUBFR - 1);
    for (int i = 0; i < L_SUBFR; i++) g[i] = 0;
    for (int i = 0; i < L_IMPULSE && i < L_SUBFR; i++) g[i] = (Word16)random_range(-12000, 12000);
    random_signal(h, L_SUBFR, (int)random_log(8, 15));
    for (int i = 0; i < L_SUBFR; i++) y[i] = 0x5a5a;
    put16("g", g, L_SUBFR); put16("h", h, L_SUBFR); put1("pos", pos);
    convolve_tc2_fx(g, h, y, pos);
    arrow(); put16("y", y, L_SUBFR); end_line();
}

static void case_correlate_tc(void)
{
    Word16 x[L_SUBFR], h[L_SUBFR], y[L_SUBFR];
    Word16 start = (Word16)random_range(0, L_SUBFR - 1), l2 = (Word16)random_range(start, L_SUBFR);
    random_signal(x, L_SUBFR, (int)random_log(8, 15)); random_signal(h, L_SUBFR, (int)random_log(8, 15));
    for (int i = 0; i < L_SUBFR; i++) y[i] = 0x5a5a;
    put16("x", x, L_SUBFR); put16("h", h, L_SUBFR); put1("start", start); put1("l2", l2);
    correlate_tc_fx(x, y, h, start, L_SUBFR, l2);
    arrow(); put16("y", y, L_SUBFR); end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "es_pred")) case_es_pred();
        else if (!strcmp(argv[2], "gain_quant")) case_gain_quant();
        else if (!strcmp(argv[2], "gain_enc_gaus")) case_gain_enc_gaus();
        else if (!strcmp(argv[2], "edyn")) case_edyn();
        else if (!strcmp(argv[2], "cod_2pos")) case_cod_2pos();
        else if (!strcmp(argv[2], "gain_trans_enc")) case_gain_trans_enc();
        else if (!strcmp(argv[2], "convolve_tc")) case_convolve_tc();
        else if (!strcmp(argv[2], "convolve_tc2")) case_convolve_tc2();
        else if (!strcmp(argv[2], "correlate_tc")) case_correlate_tc();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
