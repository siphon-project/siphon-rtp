/* Function-level oracle for the small shared functions the AMR-WB IO encoder first runs:
 * Deemph2 (lib_com/deemph_fx.c), divide1616 and copyWord8 (lib_com/basop_util.c), Mean32, conv_fx and
 * dotp_fx (lib_com/tools_fx.c), getRestrictedMode (lib_com/core_com_config_fx.c) and resetTecEnc_Fx
 * (lib_com/tec_com.c). */
#include "harness.h"
#include "prot_fx.h"
#include "basop_util.h"

static void case_deemph2(void)
{
    Word16 x[L_SUBFR], mu, mem, l;
    l = (Word16)random_range(1, L_SUBFR);
    mu = (Word16)(next_random() % 4 == 0 ? random16() : random_range(0, 32767));
    mem = (next_random() & 1) ? random16() : (Word16)random_range(-20000, 20000);
    if (next_random() & 1) { for (int i = 0; i < l; i++) x[i] = random16(); }
    else random_signal(x, l, (int)random_range(100, 32767));
    put16("x", x, l); put1("mu", mu); put1("l", l); put1("mem", mem);
    Deemph2(x, mu, l, &mem);
    arrow(); put16("x", x, l); put1("mem", mem); end_line();
}

static void case_divide1616(void)
{
    Word16 x = random16(), y = random16();
    if (next_random() % 3 == 0) { y = (Word16)random_range(-32768, 32767); x = (Word16)random_range(-(int)abs_s(y), abs_s(y)); }
    put1("x", x); put1("y", y);
    Word16 z = divide1616(x, y);
    arrow(); put1("z", z); end_line();
}

static void case_copy_word8(void)
{
    Word8 src[64], dst[64];
    int n = (int)random_range(0, 64);
    for (int i = 0; i < 64; i++) { src[i] = (Word8)next_random(); dst[i] = (Word8)next_random(); }
    printf(" src="); for (int i = 0; i < 64; i++) printf(i ? ",%d" : "%d", src[i]);
    printf(" dst="); for (int i = 0; i < 64; i++) printf(i ? ",%d" : "%d", dst[i]);
    put1("n", n);
    copyWord8(src, dst, n);
    arrow();
    printf(" dst="); for (int i = 0; i < 64; i++) printf(i ? ",%d" : "%d", dst[i]);
    end_line();
}

static void case_mean32(void)
{
    Word32 in[10];
    Word16 l = (Word16)(next_random() & 1 ? 10 : 9);
    for (int i = 0; i < l; i++) in[i] = (next_random() & 1) ? random32() : (Word32)random_range(-100000, 100000) * 1024;
    put32("in", in, l); put1("l", l);
    Word32 mean = Mean32(in, l);
    arrow(); put1("mean", mean); end_line();
}

static void case_conv(void)
{
    Word16 x[L_SUBFR], h[L_SUBFR], y[L_SUBFR];
    Word16 l = (Word16)random_range(1, L_SUBFR);
    if (next_random() & 1) { for (int i = 0; i < l; i++) { x[i] = random16(); h[i] = random16(); } }
    else { random_signal(x, l, 20000); random_signal(h, l, 32767); }
    put16("x", x, l); put16("h", h, l); put1("l", l);
    conv_fx(x, h, y, l);
    arrow(); put16("y", y, l); end_line();
}

static void case_dotp(void)
{
    Word16 x[L_FRAME], y[L_FRAME], exp = 0;
    Word16 n = (Word16)random_range(1, 200);
    if (next_random() & 1) { for (int i = 0; i < n; i++) { x[i] = random16(); y[i] = random16(); } }
    else { random_signal(x, n, (int)random_range(1, 32767)); random_signal(y, n, (int)random_range(1, 32767)); }
    put16("x", x, n); put16("y", y, n); put1("n", n);
    Word32 sum = dotp_fx(x, y, n, &exp);
    arrow(); put1("sum", sum); put1("exp", exp); end_line();
}

static void case_restricted_mode(void)
{
    static const Word32 rates[] = {5900, 7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000, 6600, 23850, 1750};
    Word32 rate = rates[next_random() % (sizeof(rates) / sizeof(rates[0]))];
    Word16 opt = (Word16)(next_random() % 3 == 0 ? 1 : (next_random() % 5 == 0 ? random16() : 0));
    put1("rate", rate); put1("opt", opt);
    Word8 mode = getRestrictedMode(rate, opt);
    arrow(); put1("mode", mode); end_line();
}

static void case_reset_tec_enc(void)
{
    TEMPORAL_ENVELOPE_CODING_ENCODER_FX tec;
    Word16 flag = (Word16)(next_random() & 1 ? 0 : (next_random() & 1 ? 1 : random16()));
    Word16 *words = (Word16 *)&tec;
    for (size_t i = 0; i < sizeof(tec) / sizeof(Word16); i++) words[i] = random16();
    put16("lo_buffer", tec.loBuffer, 31); put16("lo_temp_env", tec.loTempEnv, 16);
    put16("lo_temp_env_ns", tec.loTempEnv_ns, 16); put16("hi_temp_env", tec.hiTempEnv, 27);
    put1("tran_flag", tec.tranFlag); put1("corr_flag", tec.corrFlag); put1("flag", flag);
    resetTecEnc_Fx(&tec, flag);
    arrow();
    put16("lo_buffer", tec.loBuffer, 31); put16("lo_temp_env", tec.loTempEnv, 16);
    put16("lo_temp_env_ns", tec.loTempEnv_ns, 16); put16("hi_temp_env", tec.hiTempEnv, 27);
    put1("tran_flag", tec.tranFlag); put1("corr_flag", tec.corrFlag); end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "deemph2")) case_deemph2();
        else if (!strcmp(argv[2], "divide1616")) case_divide1616();
        else if (!strcmp(argv[2], "copy_word8")) case_copy_word8();
        else if (!strcmp(argv[2], "mean32")) case_mean32();
        else if (!strcmp(argv[2], "conv")) case_conv();
        else if (!strcmp(argv[2], "dotp")) case_dotp();
        else if (!strcmp(argv[2], "restricted_mode")) case_restricted_mode();
        else if (!strcmp(argv[2], "reset_tec_enc")) case_reset_tec_enc();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
