/* Function-level oracle for lib_enc/vad_basop.c, ffr_getSfWord32 (subband_fft.c) and the two
 * basop_util.c helpers the VAD chain needs (BASOP_Util_Cmp_Mant32Exp, limitScale16). Inputs are drawn
 * from the ranges the VAD feeds them: positive energies in Q-formats between 0 and 70, edge values
 * included. */
#include "harness.h"
#include "prot_fx.h"
#include "basop_util.h"
#include "vad_basop.h"

static Word32 random_energy(void)
{
    if (next_random() % 16 == 0) return next_random() & 1 ? 0 : (Word32)random_range(1, 3);
    int bits = 1 + (int)(next_random() % 31);
    Word32 value = (Word32)(next_random() & ((1u << bits) - 1)) | 1;
    return value < 0 ? 0x7fffffff : value;
}
static Word32 random_signed_energy(void) { Word32 v = random_energy(); return next_random() % 4 == 0 ? -v : v; }
static Word16 random_q(void) { return (Word16)random_range(0, 70); }

static void run(const char *name)
{
    if (!strcmp(name, "vad_sqrt_l")) {
        Word32 v = random_energy(); Word16 q = (Word16)random_range(0, 40);
        put32("v", &v, 1); put1("q", q);
        Word16 q_io = q; Word32 r = vad_Sqrt_l(v, &q_io);
        arrow(); put32("r", &r, 1); put1("q", q_io);
    } else if (!strcmp(name, "fft_vad_sqrt_l")) {
        Word32 v = random_energy(); Word16 q = (Word16)random_range(0, 40), q_out;
        put32("v", &v, 1); put1("q", q);
        Word32 r = fft_vad_Sqrt_l(v, q, &q_out);
        arrow(); put32("r", &r, 1); put1("q", q_out);
    } else if (!strcmp(name, "vad_l_div")) {
        Word32 a = random_energy(), b = random_energy(); if (b == 0) b = 1;
        Word16 qa = random_q(), qb = random_q(), q_out;
        put32("a", &a, 1); put32("b", &b, 1); put1("qa", qa); put1("qb", qb);
        Word32 r = VAD_L_div(a, b, qa, qb, &q_out);
        arrow(); put32("r", &r, 1); put1("q", q_out);
    } else if (!strcmp(name, "vad_log2")) {
        Word32 v = random_energy(); if (v == 0) v = 1;
        Word16 q = random_q();
        put32("v", &v, 1); put1("q", q);
        Word32 r = VAD_Log2(v, q);
        arrow(); put32("r", &r, 1);
    } else if (!strcmp(name, "vad_add_exp")) {
        T_VAD_EXP a = {random_range(0, 70), random_energy()}, b = {random_range(0, 70), random_energy()};
        put1("a_exp", a.s16Exp); put32("a_man", &a.s32Mantissa, 1); put1("b_exp", b.s16Exp); put32("b_man", &b.s32Mantissa, 1);
        T_VAD_EXP r = VAD_AddExp(a, b);
        arrow(); put1("exp", r.s16Exp); put32("man", &r.s32Mantissa, 1);
    } else if (!strcmp(name, "vad_l_add")) {
        Word32 a = random_signed_energy(), b = random_signed_energy(); Word16 qa = random_q(), qb = random_q(), q_out;
        put32("a", &a, 1); put1("qa", qa); put32("b", &b, 1); put1("qb", qb);
        Word32 r = VAD_L_ADD(a, qa, b, qb, &q_out);
        arrow(); put32("r", &r, 1); put1("q", q_out);
    } else if (!strcmp(name, "vad_l_cmp")) {
        Word32 a = random_signed_energy(), b = next_random() % 4 == 0 ? a : random_signed_energy();
        Word16 qa = random_q(), qb = next_random() % 4 == 0 ? qa : random_q();
        put32("a", &a, 1); put1("qa", qa); put32("b", &b, 1); put1("qb", qb);
        Word16 r = VAD_L_CMP(a, qa, b, qb);
        arrow(); put1("r", r);
    } else if (!strcmp(name, "fix_sqrt")) {
        Word32 v = random_energy(); Word16 q = (Word16)random_range(0, 40);
        put32("v", &v, 1); put1("q", q);
        Word16 q_io = q; Word16 r = FixSqrt(v, &q_io);
        arrow(); put1("r", r); put1("q", q_io);
    } else if (!strcmp(name, "vad_pow")) {
        Word32 base = random_energy(); if (base == 0) base = 1;
        Word32 exponent = (Word32)random_range(0x01000000, 0x10000000); Word16 q_out;
        put32("base", &base, 1); put32("exp", &exponent, 1);
        Word32 r = VAD_Pow(base, exponent, 0, 31, &q_out);
        arrow(); put32("r", &r, 1); put1("q", q_out);
    } else if (!strcmp(name, "vad_pow2")) {
        Word32 x = (Word32)random_range(-3000000, 3000000); Word16 q_out;
        put32("x", &x, 1);
        Word32 r = VAD_Pow2(x, 16, &q_out);
        arrow(); put32("r", &r, 1); put1("q", q_out);
    } else if (!strcmp(name, "cmp_mant32_exp")) {
        Word32 a = random_signed_energy(), b = next_random() % 4 == 0 ? a : random_signed_energy();
        Word16 ea = (Word16)random_range(-40, 40), eb = next_random() % 4 == 0 ? ea : (Word16)random_range(-40, 40);
        put32("a", &a, 1); put1("ea", ea); put32("b", &b, 1); put1("eb", eb);
        Word16 r = BASOP_Util_Cmp_Mant32Exp(a, ea, b, eb);
        arrow(); put1("r", r);
    } else if (!strcmp(name, "limit_scale16")) {
        Word16 s = (Word16)random_range(-200, 200);
        put1("s", s);
        Word16 r = limitScale16(s);
        arrow(); put1("r", r);
    } else if (!strcmp(name, "ffr_get_sf_word32")) {
        Word32 v[8]; for (int i = 0; i < 8; i++) v[i] = next_random() % 3 == 0 ? 0 : random_signed_energy();
        Word16 len = (Word16)random_range(0, 8);
        put32("v", v, 8); put1("len", len);
        Word16 r = ffr_getSfWord32(v, len);
        arrow(); put1("r", r);
    } else {
        fprintf(stderr, "unknown function %s\n", name); exit(2);
    }
    end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) run(argv[2]);
    return 0;
}
