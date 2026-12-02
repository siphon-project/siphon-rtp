/* Function-level oracle for the encoder-side lib_com/tools_fx.c functions:
   sort_32, minimum_32, var, var_32, std, dot_product_mat, vquant. */
#include "harness.h"
#include "prot_fx.h"
#include "basop_util.h"

#define MAXN 160

static void fill16(Word16 *x, int n)
{
    int mode = random_range(0, 3);
    if (mode == 0) random_signal(x, n, random_range(1, 32767));
    else if (mode == 1) for (int i = 0; i < n; i++) x[i] = random16();
    else if (mode == 2) for (int i = 0; i < n; i++) x[i] = (Word16)random_range(-300, 300);
    else for (int i = 0; i < n; i++) x[i] = (Word16)random_range(-30, 30);
}

static void case_sort_32(void)
{
    Word32 r[MAXN];
    int n = random_range(2, 64);
    Word16 lo = (Word16)random_range(0, n - 1), up = (Word16)random_range(lo, n - 1);
    for (int i = 0; i < n; i++) r[i] = (next_random() & 1) ? random32() : (Word32)random_range(-5, 5);
    put32("r", r, n); put1("lo", lo); put1("up", up);
    sort_32_fx(r, lo, up);
    arrow(); put32("r", r, n); end_line();
}

static void case_minimum_32(void)
{
    Word32 x[MAXN], mn;
    int n = random_range(1, 64);
    for (int i = 0; i < n; i++) x[i] = (next_random() & 1) ? random32() : (Word32)random_range(-3, 3);
    put32("vec", x, n); put1("lvec", n);
    Word16 idx = minimum_32_fx(x, (Word16)n, &mn);
    arrow(); put1("idx", idx); put1("min", mn); end_line();
}

static void case_var(void)
{
    Word16 x[MAXN];
    Word16 len = (Word16)random_range(1, 64), qx = (Word16)random_range(0, 15);
    fill16(x, len);
    put16("x", x, len); put1("len", len); put1("qx", qx);
    Word16 v = var_fx(x, qx, len);
    Word32 v32 = var_fx_32(x, qx, len);
    arrow(); put1("v", v); put1("v32", v32); end_line();
}

static void case_std(void)
{
    Word16 x[MAXN];
    Word16 len = (Word16)random_range(1, 64);
    fill16(x, len);
    put16("x", x, len); put1("len", len);
    Word16 v = std_fx(x, len);
    arrow(); put1("v", v); end_line();
}

static void case_dot_product_mat(void)
{
    Word16 x[16]; Word32 a[16 * 16];
    Word16 m = (Word16)random_range(1, 16);
    for (int i = 0; i < m; i++) x[i] = (Word16)random_range(-32768, 32767);
    for (int i = 0; i < m * m; i++) a[i] = (next_random() & 1) ? (Word32)random_range(-100000, 100000) : random32();
    put16("x", x, m); put32("a", a, m * m); put1("m", m);
    Word32 s = dot_product_mat_fx(x, a, m);
    arrow(); put1("s", s); end_line();
}

static void case_vquant(void)
{
    Word16 x[16], mean[16], xq[16], cb[16 * 64];
    Word16 dim = (Word16)random_range(1, 16), cbsize = (Word16)random_range(1, 64);
    int use_mean = (int)(next_random() & 1), use_xq = (int)(next_random() & 1);
    for (int i = 0; i < dim; i++) { x[i] = (Word16)random_range(-8000, 8000); mean[i] = (Word16)random_range(-4000, 4000); xq[i] = 0; }
    for (int i = 0; i < dim * cbsize; i++) cb[i] = (Word16)random_range(-9000, 9000);
    if (next_random() % 6 == 0) for (int i = 0; i < dim; i++) x[i] = cb[(dim * (cbsize - 1)) + i];
    /* duplicate codevectors, so the tie-break (the first minimum wins) is exercised */
    if (cbsize > 1 && (next_random() & 1)) {
        int from = random_range(0, cbsize - 1), to = random_range(0, cbsize - 1);
        for (int i = 0; i < dim; i++) cb[to * dim + i] = cb[from * dim + i];
        if (next_random() & 1) for (int i = 0; i < dim; i++) x[i] = cb[from * dim + i];
    }
    put16("x", x, dim); put16("mean", mean, dim); put16("cb", cb, dim * cbsize);
    put1("dim", dim); put1("cbsize", cbsize); put1("use_mean", use_mean); put1("use_xq", use_xq);
    /* every call of the encoder passes the same buffer as x and xq */
    Word16 idx = vquant_fx(x, use_mean ? mean : NULL, x, cb, dim, cbsize);
    arrow(); put1("idx", idx); put16("x", x, dim); end_line();
}

static void case_cmp_mant32_exp(void)
{
    Word32 a_m = (next_random() % 5 == 0) ? (Word32)random_range(-2, 2) : random32();
    Word32 b_m = (next_random() & 1) ? a_m : ((next_random() % 5 == 0) ? (Word32)random_range(-2, 2) : random32());
    Word16 a_e = (Word16)random_range(-20, 20), b_e = (next_random() & 1) ? a_e : (Word16)random_range(-20, 20);
    if (next_random() % 4 == 0) { b_m = a_m << random_range(0, 3); b_e = (Word16)(a_e + (next_random() & 3)); }
    put1("a_m", a_m); put1("a_e", a_e); put1("b_m", b_m); put1("b_e", b_e);
    Word16 r = BASOP_Util_Cmp_Mant32Exp(a_m, a_e, b_m, b_e);
    arrow(); put1("r", r); end_line();
}

static void case_norm_l_dim2_cplx(void)
{
    static Word32 re_store[8][16], im_store[8][16];
    const Word32 *re[8], *im[8];
    int magnitude = random_range(0, 3) == 0 ? 0 : random_range(1, 30);
    for (int c = 0; c < 8; c++) {
        re[c] = re_store[c]; im[c] = im_store[c];
        for (int b = 0; b < 16; b++) {
            re_store[c][b] = magnitude ? (Word32)random_range(-(1 << magnitude), 1 << magnitude) : 0;
            im_store[c][b] = magnitude ? (Word32)random_range(-(1 << magnitude), 1 << magnitude) : 0;
        }
    }
    Word16 start_band = (Word16)random_range(0, 15), stop_band = (Word16)random_range(start_band, 16);
    Word16 start_slot = (Word16)random_range(0, 7), stop_slot = (Word16)random_range(start_slot, 8);
    put32("re", &re_store[0][0], 128); put32("im", &im_store[0][0], 128);
    put1("start_band", start_band); put1("stop_band", stop_band);
    put1("start_slot", start_slot); put1("stop_slot", stop_slot);
    Word16 r = BASOP_util_norm_l_dim2_cplx(re, im, start_band, stop_band, start_slot, stop_slot);
    arrow(); put1("r", r); end_line();
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } table[] = {
        {"sort_32", case_sort_32}, {"minimum_32", case_minimum_32}, {"var", case_var},
        {"std", case_std}, {"cmp_mant32_exp", case_cmp_mant32_exp}, {"norm_l_dim2_cplx", case_norm_l_dim2_cplx}, {"dot_product_mat", case_dot_product_mat}, {"vquant", case_vquant},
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
