/* Function-level oracle for the BC-TCVQ LSF quantiser of lib_enc/lsf_enc_fx.c (the static BcTcvq_*,
 * optimalPath, quantEnc, buildCode and SVQ_2d reached through qlsf_ARSN_tcvq_Enc_16k_fx).
 *
 *   fn_enc_lsf_bctcvq corpus qlsf_arsn COUNT SEED
 *
 * Inputs are in the range the 16 kHz VOICED path feeds it: the LSF residual (x2.56) after the mean
 * (and AR prediction) is removed, magnitudes of a few hundred to a few thousand, weights around Q10
 * as Unified_weighting_fx gives, nBits - 1 of the 31 / 40 bit allocations; a tenth of the cases use
 * wide magnitudes so the saturating paths are taken too. */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "../../c-code/lib_enc/lsf_enc_fx.c"

static void case_qlsf_arsn(void)
{
    Word16 x[M], w[M], y[M], indice[12];
    int magnitude = (next_random() % 10) ? random_range(100, 3000) : 32767;
    int safety_net = (int)(next_random() & 1);
    static const int bits[] = {29, 30, 31, 39, 40};
    Word16 n_bits = (Word16)bits[next_random() % 5];
    for (int i = 0; i < M; i++) {
        x[i] = (Word16)random_range(-magnitude, magnitude);
        w[i] = (Word16)((next_random() % 10) ? random_range(64, 6000) : random_range(1, 32767));
    }
    memset(y, 0x55, sizeof(y));
    memset(indice, 0x55, sizeof(indice));
    Word32 error = qlsf_ARSN_tcvq_Enc_16k_fx(x, y, indice, w, n_bits, (Word16)safety_net);
    put16("x", x, M); put16("w", w, M); put1("n_bits", n_bits); put1("safety_net", safety_net);
    arrow();
    put16("y", y, M); put1("error", error);
    put16("indice", indice, n_bits > 30 ? 12 : 10);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(argv[2], "qlsf_arsn")) case_qlsf_arsn();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
