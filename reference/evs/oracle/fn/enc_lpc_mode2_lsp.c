/* Function-level oracle for the LPC to LSP root search of lib_com/lsf_tools_fx.c: lpc2lsp_fx,
 * lsp_weights_fx, polynomial_eval_fx, root_search_fx and calc_weight.
 *
 * The LPC vectors are built from random ordered LSP frequencies (the polynomial of the LSP set), so
 * every root search runs on a polynomial the TBE LPC analysis could produce; a share of the cases
 * perturbs a coefficient so that a root is lost and the previous-LSP fallback runs.
 *
 *   corpus lpc2lsp COUNT SEED | lsp_weights | polynomial_eval | root_search | calc_weight
 */
#include <math.h>
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"

Word16 root_search_fx(Word16 low, Word16 high, Word32 *v_low, Word32 *coef, Word16 order);
Word32 calc_weight(Word16 delta1, Word16 delta2, Word16 *n1);
Word32 polynomial_eval_fx(Word16 f, Word32 *coef, Word16 order);

static const int orders[] = {6, 10};

/* Ordered LSP frequencies in radians, at least `gap` apart. */
static void random_omegas(double *omega, int order, double gap)
{
    double room = 3.14159265358979 - gap * (order + 1);
    double cuts[16];
    for (int i = 0; i < order; i++) cuts[i] = room * (next_random() % 100000) / 100000.0;
    for (int i = 0; i < order; i++)
        for (int j = i + 1; j < order; j++)
            if (cuts[j] < cuts[i]) { double t = cuts[i]; cuts[i] = cuts[j]; cuts[j] = t; }
    for (int i = 0; i < order; i++) omega[i] = cuts[i] + gap * (i + 1);
}

/* a[0..order) = a_1..a_order of A(z) = (P(z) + Q(z)) / 2 for the LSFs omega, Q27. */
static void lsf_to_lpc_q27(const double *omega, int order, Word32 *a)
{
    double p[18] = {1.0}, q[18] = {1.0};
    int pn = 0, qn = 0;
    /* P: (1 + z^-1) times the odd-index pairs, Q: (1 - z^-1) times the even-index pairs */
    p[1] = 1.0; pn = 1; q[1] = -1.0; qn = 1;
    for (int k = 0; k < order; k++) {
        double *poly = (k & 1) ? q : p;
        int *n = (k & 1) ? &qn : &pn;
        double c = -2.0 * cos(omega[k]);
        double next[18] = {0};
        for (int i = 0; i <= *n; i++) {
            next[i] += poly[i];
            next[i + 1] += c * poly[i];
            next[i + 2] += poly[i];
        }
        *n += 2;
        for (int i = 0; i <= *n; i++) poly[i] = next[i];
    }
    for (int i = 1; i <= order; i++) {
        double value = 0.5 * (p[i] + q[i]);
        a[i - 1] = (Word32)floor(value * 134217728.0 + 0.5);
    }
}

/* The P polynomial of lpc2lsp_fx (Q26) from a[0..order). */
static void build_p(const Word32 *a, int order, Word32 *p)
{
    p[0] = L_deposit_h(0x400);
    for (int i = 1; i < order / 2 + 1; i++) {
        Word32 acc = L_sub(a[order - i], a[i - 1]);
        acc = L_add(acc, L_shl(a[i - 1], 1));
        p[i] = L_sub(L_negate(L_shr(acc, 1)), p[i - 1]);
    }
}

static void case_lpc2lsp(void)
{
    int order = orders[random_range(0, 1)];
    double omega[16];
    Word32 a[16];
    Word16 freq[16], old_freq[16];
    random_omegas(omega, order, 0.12 + 0.08 * (next_random() % 4));
    lsf_to_lpc_q27(omega, order, a);
    if (random_range(0, 4) == 0) a[random_range(0, order - 1)] += random_range(-3, 3) * (Word32)(1 << random_range(20, 27));
    for (int i = 0; i < order; i++) old_freq[i] = (Word16)(1000 * (i + 1));
    memset(freq, 0x55, sizeof(freq));
    put32("a", a, order); put16("old_freq", old_freq, order); put1("order", order);
    Word16 flag = lpc2lsp_fx(a, freq, old_freq, (Word16)order);
    arrow();
    put1("flag", flag); put16("freq", freq, order);
    end_line();
}

static void case_lsp_weights(void)
{
    int order = orders[random_range(0, 1)];
    Word16 lsp[16], w[20], q_out = 0x5555;
    int gap = random_range(1, 800);
    int span = 16384 - gap * (order + 1);
    int cuts[16];
    for (int i = 0; i < order; i++) cuts[i] = random_range(0, span);
    for (int i = 0; i < order; i++)
        for (int j = i + 1; j < order; j++)
            if (cuts[j] < cuts[i]) { int t = cuts[i]; cuts[i] = cuts[j]; cuts[j] = t; }
    for (int i = 0; i < order; i++) lsp[i] = (Word16)(cuts[i] + gap * (i + 1));
    memset(w, 0x55, sizeof(w));
    put16("lsp", lsp, order); put1("order", order);
    lsp_weights_fx(lsp, w, (Word16)order, &q_out);
    arrow();
    put16("w", w, order); put1("q_out", q_out);
    end_line();
}

static void case_polynomial_eval(void)
{
    int order = orders[random_range(0, 1)];
    double omega[16];
    Word32 a[16], p[11];
    random_omegas(omega, order, 0.05);
    lsf_to_lpc_q27(omega, order, a);
    build_p(a, order, p);
    Word16 f = (Word16)random_range(0, 511);
    put32("coef", p, order / 2 + 1); put1("f", f); put1("order", order);
    Word32 value = polynomial_eval_fx(f, p, (Word16)order);
    arrow();
    put1("value", value);
    end_line();
}

/* An order-2 polynomial P(x) = 1024 * (cos[x] - cos[f]) with a root exactly at the table index f: the
 * binary search hits it as an interval midpoint (the exact-zero return of root_search_fx). */
static void case_root_search_exact(void)
{
    extern const Word16 cos_table[];
    Word32 p[2];
    int f;
    do { f = random_range(8, 400); } while (cos_table[f] % 16 != 0);
    p[0] = L_deposit_h(0x400);
    p[1] = (Word32)(-(cos_table[f] / 16)) << 16;
    int d = random_range(1, 8);
    Word16 low = (Word16)(f - d), high = (Word16)(f + d);
    Word32 v_low = polynomial_eval_fx(low, p, 2);
    put32("coef", p, 2); put1("low", low); put1("high", high); put1("v_low", v_low); put1("order", 2);
    Word16 root = root_search_fx(low, high, &v_low, p, 2);
    arrow();
    put1("root", root); put1("v_low_out", v_low);
    end_line();
}

static void case_root_search(void)
{
    if (random_range(0, 7) == 0) { case_root_search_exact(); return; }
    int order = orders[random_range(0, 1)];
    double omega[16];
    Word32 a[16], p[11];
    random_omegas(omega, order, 0.05);
    lsf_to_lpc_q27(omega, order, a);
    build_p(a, order, p);
    Word16 low = (Word16)(8 * random_range(0, 60));
    Word16 high = (Word16)(low + 8 * random_range(1, 4));
    if (high > 511) high = 511;
    Word32 v_low = (next_random() & 3) == 0 ? random32() : polynomial_eval_fx(low, p, (Word16)order);
    put32("coef", p, order / 2 + 1); put1("low", low); put1("high", high); put1("v_low", v_low);
    put1("order", order);
    Word16 root = root_search_fx(low, high, &v_low, p, (Word16)order);
    arrow();
    put1("root", root); put1("v_low_out", v_low);
    end_line();
}

static void case_calc_weight(void)
{
    Word16 delta1 = (Word16)random_range(0, 16384), delta2 = (Word16)random_range(0, 16384), n1 = 0;
    if (random_range(0, 6) == 0) delta1 = (Word16)random_range(0, 3);
    if (random_range(0, 6) == 0) delta2 = (Word16)random_range(0, 3);
    put1("delta1", delta1); put1("delta2", delta2);
    Word32 weight = calc_weight(delta1, delta2, &n1);
    arrow();
    put1("weight", weight); put1("n1", n1);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    const char *function = argv[2];
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(function, "lpc2lsp")) case_lpc2lsp();
        else if (!strcmp(function, "lsp_weights")) case_lsp_weights();
        else if (!strcmp(function, "polynomial_eval")) case_polynomial_eval();
        else if (!strcmp(function, "root_search")) case_root_search();
        else if (!strcmp(function, "calc_weight")) case_calc_weight();
        else { fprintf(stderr, "unknown function %s\n", function); return 2; }
    }
    return 0;
}
