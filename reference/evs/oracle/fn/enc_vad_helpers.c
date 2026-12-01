/* Function-level oracle for the file-local helpers of lib_enc/vad_fx.c and lib_enc/nois_est_fx.c
 * (vad_snr_log_fx, sign_thr_snr_acc_fx, noise_est_ln_q8_fx, eps_quota_fx) and for the exported
 * noise_est_AR1_Qx: the sources are included so the `static` functions can be reached. The big
 * functions that call them are proven on the encoder's own inputs by enc_vad_trace.c. */
#include "harness.h"
#include "prot_fx.h"
#include "rom_enc_fx.h"
#include "../../c-code/lib_enc/vad_fx.c"
#include "../../c-code/lib_enc/nois_est_fx.c"

/* An energy-like Word32 in [1, 2^30], log-uniform. */
static Word32 random_energy(void)
{
    int bits = 1 + (int)(next_random() % 30);
    Word32 value = (Word32)(next_random() & ((1u << bits) - 1)) | 1;
    return value > 0x40000000 ? 0x40000000 : value;
}

static void case_vad_snr_log(void)
{
    Word32 l_snr = random_energy();
    Word16 scale = (Word16)(next_random() % 3 == 0 ? random_range(1, 32767) : (next_random() & 1 ? 24660 : 2466));
    put32("l_snr", &l_snr, 1); put1("scale", scale);
    Word16 result = vad_snr_log_fx(l_snr, scale);
    arrow(); put1("ret", result); end_line();
}

static void case_sign_thr_snr_acc(void)
{
    Word32 sum = next_random() % 4 == 0 ? random32() : random_energy(), l_snr = next_random() % 4 == 0 ? random32() : random_energy();
    Word16 sign_thr = (Word16)(next_random() & 1 ? random_range(1, 64) : random16());
    Word16 min_snr = (Word16)(next_random() & 1 ? random_range(0, 20) : random16());
    put32("sum", &sum, 1); put32("l_snr", &l_snr, 1); put1("sign_thr", sign_thr); put1("min_snr", min_snr);
    sign_thr_snr_acc_fx(&sum, l_snr, sign_thr, min_snr);
    arrow(); put32("sum", &sum, 1); end_line();
}

static void case_noise_est_ar1(void)
{
    Word16 x = random16(), y = random16(), alpha = (Word16)(next_random() & 1 ? random_range(0, 32767) : random16());
    put1("x", x); put1("y", y); put1("alpha", alpha);
    Word16 result = noise_est_AR1_Qx(x, y, alpha);
    arrow(); put1("ret", result); end_line();
}

static void case_noise_est_ln_q8(void)
{
    Word32 l_enr = next_random() % 8 == 0 ? (Word32)random_range(0, 3) : random_energy();
    Word16 flag = (Word16)(next_random() & 1);
    Word16 q = (Word16)random_range(0, 30);
    put32("l_enr", &l_enr, 1); put1("flag", flag); put1("q", q);
    Word16 result = noise_est_ln_q8_fx(l_enr, flag, q);
    arrow(); put1("ret", result); end_line();
}

static void case_eps_quota(void)
{
    /* prediction error energies: non-negative, as the pairs of L_Extract; a zero denominator now and then */
    Word32 num = next_random() % 8 == 0 ? 0 : random_energy();
    Word32 den = next_random() % 8 == 0 ? 0 : random_energy();
    Word16 num_h, num_l, den_h, den_l;
    L_Extract(num, &num_h, &num_l);
    L_Extract(den, &den_h, &den_l);
    Word16 q_out = (Word16)(next_random() & 1 ? 12 - (int)(next_random() & 1) : random_range(0, 15));
    put1("num_h", num_h); put1("num_l", num_l); put1("den_h", den_h); put1("den_l", den_l); put1("q_out", q_out);
    Word32 result = eps_quota_fx(num_h, num_l, den_h, den_l, q_out);
    arrow(); put32("ret", &result, 1); end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "vad_snr_log")) case_vad_snr_log();
        else if (!strcmp(argv[2], "sign_thr_snr_acc")) case_sign_thr_snr_acc();
        else if (!strcmp(argv[2], "noise_est_ar1_qx")) case_noise_est_ar1();
        else if (!strcmp(argv[2], "noise_est_ln_q8")) case_noise_est_ln_q8();
        else if (!strcmp(argv[2], "eps_quota")) case_eps_quota();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
