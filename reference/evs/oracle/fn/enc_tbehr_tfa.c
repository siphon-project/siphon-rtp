/* Function-level oracle for lib_enc/tfa_enc.c (tfaEnc_TBE_fx) and the encoder side of lib_com/tec_com.c
 * (tecEnc_TBE_fx, set_TEC_TFA_code_fx) as evs_enc_fx drives them in MODE2.
 *
 * Domain: the energies are what tfaCalcEnv_fx makes of a 16 kHz SHB target (random walks and noise
 * at several levels, silent sub-frames included, so the arithmetic mean sits on both sides of the
 * lower limit), Q_enr = 2 * Q_shb_spch with Q_shb_spch the Q of the SHB target (0..3), voicing in
 * Q15 and pitch in Q6 around the decision thresholds, last_core 0..3, coder_type 0..7. */
#include "harness.h"
#include "prot_fx.h"
#include "cnst_fx.h"

static void level_signal(Word16 *x, int n)
{
    static const int levels[] = {32767, 8000, 2000, 300, 40, 0};
    for (int i = 0; i < n; i += 20) {
        int level = levels[random_range(0, 5)];
        if (next_random() % 4 == 0 && i > 0) level = (x[i - 1] != 0) ? 0 : 2000;
        for (int j = i; j < i + 20 && j < n; j++) x[j] = level == 0 ? 0 : (Word16)random_range(-level, level);
    }
    if (next_random() % 3 == 0) {
        /* a flat frame: one level everywhere, so the geometric mean sits next to the arithmetic one */
        int level = levels[random_range(1, 4)];
        for (int i = 0; i < n; i++) x[i] = (Word16)random_range(-level, level);
    }
}

static void case_tfa_enc_tbe(void)
{
    Word16 speech[L_FRAME16k], voicing[3], pitch_buf[4];
    Word32 enr[N_TEC_TFA_SUBFR];
    Word16 last_core = (Word16)random_range(0, 3);
    Word16 q_enr = (Word16)(2 * random_range(0, 3));
    level_signal(speech, L_FRAME16k);
    tfaCalcEnv_fx(speech, enr);
    if (next_random() % 8 == 0) for (int i = 0; i < N_TEC_TFA_SUBFR; i++) enr[i] = random32() & 0x7fffffff;
    voicing[2] = (Word16)random_range(0, 32767);
    if (next_random() % 2) { voicing[0] = (Word16)random_range(20000, 32767); voicing[1] = (Word16)random_range(20000, 32767); }
    else { voicing[0] = (Word16)random_range(0, 32767); voicing[1] = (Word16)random_range(0, 32767); }
    for (int i = 0; i < 4; i++) pitch_buf[i] = (Word16)(next_random() % 2 ? random_range(6000, 9000) : random_range(1280, 18500));
    /* the decision thresholds themselves: pitch sum exactly 110 (Q6), voicing sum exactly 0.70 (Q15) */
    if (next_random() % 6 == 0) for (int i = 0; i < 4; i++) pitch_buf[i] = 7040;
    if (next_random() % 6 == 0) { pitch_buf[0] = 7042; pitch_buf[1] = 7042; pitch_buf[2] = 7040; pitch_buf[3] = 7040; }
    /* the energy lower limit: the arithmetic mean exactly 10000 / N_TEC_TFA_SUBFR (Q_enr), or one step either side */
    if (next_random() % 6 == 0) {
        for (int i = 0; i < N_TEC_TFA_SUBFR; i++) enr[i] = 0;
        enr[random_range(0, N_TEC_TFA_SUBFR - 1)] = (10000 << q_enr) + 16 * random_range(-1, 1);
    }
    if (next_random() % 6 == 0) {
        /* flat frame with the mean on the limit: Q_enr 4, every energy in 10000..10015 (so 16 * (E >> 4) = 10000) */
        q_enr = 4;
        for (int i = 0; i < N_TEC_TFA_SUBFR; i++) enr[i] = random_range(9984, 10020);
    }
    if (next_random() % 6 == 0) { voicing[0] = 22938; voicing[1] = 22938; }
    put32("enr", enr, N_TEC_TFA_SUBFR); put16("voicing", voicing, 3); put16("pitch_buf", pitch_buf, 4);
    put1("last_core", last_core); put1("q_enr", q_enr);
    Word16 flag = tfaEnc_TBE_fx(enr, last_core, voicing, pitch_buf, q_enr);
    printf(" ->"); put1("flag", flag); printf("\n");
}

static void case_tec_enc_tbe(void)
{
    Word16 voicing[3];
    Word16 corr_flag = (Word16)random_range(0, 2);
    Word16 coder_type = (Word16)random_range(0, 7);
    for (int i = 0; i < 3; i++) voicing[i] = (Word16)(next_random() % 3 ? random_range(0, 32767) : random_range(11000, 20000));
    put1("corr_flag", corr_flag); put16("voicing", voicing, 3); put1("coder_type", coder_type);
    tecEnc_TBE_fx(&corr_flag, voicing, coder_type);
    printf(" ->"); put1("corr_flag", corr_flag); printf("\n");
}

static void case_set_tec_tfa_code(void)
{
    Word16 corr_flag = (Word16)random_range(0, 2), tec_flag = (Word16)random_range(0, 1), tfa_flag = (Word16)random_range(0, 1);
    put1("corr_flag", corr_flag); put1("tec_flag", tec_flag); put1("tfa_flag", tfa_flag);
    set_TEC_TFA_code_fx(corr_flag, &tec_flag, &tfa_flag);
    printf(" ->"); put1("tec_flag", tec_flag); put1("tfa_flag", tfa_flag); printf("\n");
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        const char *f = argv[2];
        if (!strcmp(f, "tfa_enc_tbe")) case_tfa_enc_tbe();
        else if (!strcmp(f, "tec_enc_tbe")) case_tec_enc_tbe();
        else if (!strcmp(f, "set_tec_tfa_code")) case_set_tec_tfa_code();
        else { fprintf(stderr, "unknown function %s\n", f); return 2; }
    }
    return 0;
}
