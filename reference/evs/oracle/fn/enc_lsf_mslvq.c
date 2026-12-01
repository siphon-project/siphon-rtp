/* Function-level oracle for lib_enc/mslvq_enc_fx.c (the lsf bundle) and multiply32_32_64_fx.
 *
 *   corpus mslvq COUNT SEED | mslvq_cng | c2idx | find_pos | multiply32_32_64
 *
 * `mslvq` and `mslvq_cng` run the quantiser and then index_lvq_fx on its own output (which reaches
 * encode_comb, encode_sign_pc1, index_leaders, take_out_val, find_pos and c2idx), with the offset
 * and scale-count tables the reference builds with init_lvq_fx. Inputs are residuals around the
 * structure's own standard deviation and weights in the range the LSF weighting produces. */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "../../c-code/lib_enc/mslvq_enc_fx.c"

static Word32 offset_scale1[MAX_NO_MODES][MAX_NO_SCALES + 1], offset_scale2[MAX_NO_MODES][MAX_NO_SCALES + 1];
static Word32 offset_scale1_p[MAX_NO_MODES_p][MAX_NO_SCALES + 1], offset_scale2_p[MAX_NO_MODES_p][MAX_NO_SCALES + 1];
static Word16 no_scales[MAX_NO_MODES][2], no_scales_p[MAX_NO_MODES_p][2];

static void random_weights(Word16 *w)
{
    int style = next_random() % 4;
    for (int i = 0; i < M; i++) {
        if (style == 0) w[i] = (Word16)random_range(1, 32767);
        else w[i] = (Word16)random_range(50, 3000);
    }
}

static void random_residual(Word16 *data, const Word16 *sigma)
{
    int style = next_random() % 5;
    for (int i = 0; i < M; i++) {
        int s = sigma[i];
        if (style == 0) data[i] = random16();
        else if (style == 1) data[i] = (Word16)random_range(-6 * s, 6 * s);
        else if (style == 2) data[i] = (next_random() & 7) ? 0 : (Word16)random_range(-3 * s, 3 * s);
        else data[i] = (Word16)random_range(-2 * s, 2 * s);
    }
}

static void print_result(Word32 dist, const Word16 *quant, const Word16 *cv, const Word16 *lead, const Word16 *scale,
                         const Word16 *index)
{
    arrow();
    put32("dist", &dist, 1); put16("quant", quant, M); put16("cv", cv, M);
    put16("lead", lead, 2); put16("scale", scale, 2); put16("index", index, 3);
    end_line();
}

/* A (mode, mode_glb) pair of the safety-net (pred 0) or predictive quantiser the encoder can select. */
static void random_structure(int pred, Word16 *mode, Word16 *mode_glb)
{
    for (;;) {
        int modes = pred ? 19 : 18;
        int m = random_range(0, modes - 1);
        int width = pred ? 32 : 21;
        int k = random_range(0, width - 1);
        int min_bits = pred ? min_lat_bits_pred_fx[m] : min_lat_bits_SN_fx[m];
        if (min_bits < 0) continue;
        int base = pred ? offset_lvq_modes_pred_fx[m] : offset_lvq_modes_SN_fx[m];
        int in = pred ? offset_in_lvq_mode_pred_fx[m][k] : offset_in_lvq_mode_SN_fx[m][k];
        int glb = base + in;
        if (glb < 0 || glb >= (pred ? MAX_NO_MODES_p : MAX_NO_MODES)) continue;
        const Word16 *leaders = pred ? no_lead_p_fx[glb] : no_lead_fx[glb];
        if (leaders[0] <= 0) continue;
        /* calculate_min_dist_fx sums only the first truncation's leaders and reuses those sums for
         * every later one: a structure whose later truncation has MORE leaders (e.g. no_lead_fx[111]
         * = 46, 48, ...) reads uninitialised stack, so it is out of domain. */
        int uninitialised = 0;
        for (int half = 0; half < 2; half++)
            for (int t = 1; t < MAX_NO_SCALES; t++)
                if (leaders[half * MAX_NO_SCALES + t] > leaders[half * MAX_NO_SCALES]) uninitialised = 1;
        if (uninitialised) continue;
        *mode = (Word16)m; *mode_glb = (Word16)glb;
        return;
    }
}

static void case_mslvq(void)
{
    Word16 data[M], w[M], quant[M] = {0}, cv[M] = {0}, lead[2] = {0}, scale[2] = {0}, index[3] = {0};
    Word16 mode, mode_glb, pred = (Word16)(next_random() % 3 ? 1 : 0), pred_flag = pred ? (Word16)(1 + (next_random() & 1)) : 0;
    random_structure(pred, &mode, &mode_glb);
    random_residual(data, pred ? sigma_p_fx[mode] : sigma_MSLVQ_fx[mode]);
    random_weights(w);
    put16("data", data, M); put16("w", w, M); put1("mode", mode); put1("mode_glb", mode_glb); put1("pred_flag", pred_flag);
    Word32 dist = mslvq_fx(data, quant, cv, lead, scale, w, mode, mode_glb, pred_flag, pred ? no_scales_p : no_scales);
    if (pred) index_lvq_fx(cv, lead, scale, mode_glb, index, &offset_scale1_p[0][0], &offset_scale2_p[0][0], &no_scales_p[0][0]);
    else index_lvq_fx(cv, lead, scale, mode_glb, index, &offset_scale1[0][0], &offset_scale2[0][0], &no_scales[0][0]);
    print_result(dist, quant, cv, lead, scale, index);
}

static void case_mslvq_cng(void)
{
    Word16 data[M], w[M], quant[M] = {0}, cv[M] = {0}, lead[2] = {0}, scale[2] = {0}, index[3] = {0};
    Word16 idx_cv = (Word16)random_range(0, 15);
    random_residual(data, sigma_MSLVQ_fx[LVQ_COD_MODES + idx_cv]);
    random_weights(w);
    put16("data", data, M); put16("w", w, M); put1("idx_cv", idx_cv);
    Word32 dist = mslvq_cng_fx(idx_cv, data, quant, cv, lead, scale, w, &no_scales[0][0]);
    index_lvq_fx(cv, lead, scale, START_CNG + idx_cv, index, &offset_scale1[0][0], &offset_scale2[0][0], &no_scales[0][0]);
    print_result(dist, quant, cv, lead, scale, index);
}

static void case_c2idx(void)
{
    Word16 n = (Word16)random_range(1, 8), k = (Word16)random_range(1, n), p[8] = {0}, p_in[8] = {0};
    /* k ascending positions among n */
    int chosen = 0;
    for (int i = 0; i < n && chosen < k; i++)
        if (random_range(0, n - i - 1) < k - chosen) p[chosen++] = (Word16)i;
    memcpy(p_in, p, sizeof(p));
    put1("n", n); put1("k", k); put16("p", p_in, 8);
    Word16 index = c2idx_fx(n, p, k);
    arrow(); put1("index", index); put16("p_out", p, 8); end_line();
}

static void case_find_pos(void)
{
    Word16 c[8], p[8] = {0}, len = (Word16)random_range(0, 8), arg = (Word16)random_range(0, 3);
    for (int i = 0; i < 8; i++) c[i] = (Word16)random_range(0, 3);
    put16("c", c, 8); put1("len", len); put1("arg", arg);
    Word16 count = find_pos_fx(c, len, arg, p);
    arrow(); put1("count", count); put16("p", p, 8); end_line();
}

static void case_multiply32_32_64(void)
{
    Word32 x = (Word32)(next_random() & 0x3fffffff), y = (Word32)(next_random() & 0x3fffffff), res[2];
    if (next_random() % 5 == 0) x = (next_random() & 1) ? 0 : 0x3fffffff;
    if (next_random() % 5 == 0) y = (next_random() & 1) ? 0 : 0x3fffffff;
    put32("x", &x, 1); put32("y", &y, 1);
    multiply32_32_64_fx(x, y, res);
    arrow(); put32("res", res, 2); end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    init_lvq_fx(offset_scale1, offset_scale2, offset_scale1_p, offset_scale2_p, no_scales, no_scales_p);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "mslvq")) case_mslvq();
        else if (!strcmp(argv[2], "mslvq_cng")) case_mslvq_cng();
        else if (!strcmp(argv[2], "c2idx")) case_c2idx();
        else if (!strcmp(argv[2], "find_pos")) case_find_pos();
        else if (!strcmp(argv[2], "multiply32_32_64")) case_multiply32_32_64();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
