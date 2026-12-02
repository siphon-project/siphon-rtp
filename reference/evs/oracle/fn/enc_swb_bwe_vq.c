/* Function-level oracle for the static helpers of lib_enc/swb_bwe_enc_fx.c that the SWB bandwidth
 * extension encoder runs: delay_input_signal_fx, freq_weights_fx, vqWithCand_w_fx, vqSimple_w_fx,
 * MSVQ_Interpol_Tran_fx and msvq_interpol_fx. The reference file is included so its static
 * functions can be called.
 *
 *   corpus delay | weights | cand | simple | tran | msvq  COUNT SEED
 */
#include "harness.h"
#include "../../c-code/lib_enc/swb_bwe_enc_fx.c"

/* an envelope energy vector (Q8) of the size the encoder produces: a mean around -2000..4000 with spread */
static void make_energies(Word16 *x, int n)
{
    int mean = random_range(-3000, 5000), spread = random_range(50, 2500);
    for (int i = 0; i < n; i++) {
        int value = mean + random_range(-spread, spread);
        if (random_range(0, 19) == 0) value = -24576;   /* a silent band */
        x[i] = (Word16)value;
    }
}

static void case_delay(void)
{
    Word16 old_sig[200], cur_sig[330], new_sig[330], old_copy[200], new_copy[330];
    int m1 = random_range(0, 1) ? 140 : 174, m2 = m1 == 140 ? 256 : 320;
    int scale_old = random_range(0, 14), scale_new = random_range(0, 14);
    Word16 q_old = (Word16)random_range(-4, 12), q_new = (Word16)random_range(-4, 12);
    Word16 q_old_in = q_old, q_new_in = q_new;
    for (int i = 0; i < m1; i++) old_sig[i] = (Word16)(random_range(-32768, 32767) >> scale_old);
    for (int i = 0; i < m2; i++) new_sig[i] = (Word16)(random_range(-32768, 32767) >> scale_new);
    if (random_range(0, 9) == 0) memset(old_sig, 0, sizeof(old_sig[0]) * m1);
    if (random_range(0, 9) == 0) memset(new_sig, 0, sizeof(new_sig[0]) * m2);
    memcpy(old_copy, old_sig, sizeof(old_sig[0]) * m1);
    memcpy(new_copy, new_sig, sizeof(new_sig[0]) * m2);
    memset(cur_sig, 0, sizeof(cur_sig));
    put1("m1", m1); put1("m2", m2); put1("q_old", q_old_in); put1("q_new", q_new_in);
    put16("old_sig", old_copy, m1); put16("new_sig", new_copy, m2);
    delay_input_signal_fx(old_sig, cur_sig, new_sig, (Word16)m1, (Word16)m2, &q_old, &q_new);
    arrow();
    put16("old_out", old_sig, m1); put16("cur_out", cur_sig, m2); put16("new_out", new_sig, m2);
    put1("q_old_out", q_old); put1("q_new_out", q_new);
    end_line();
}

static void case_weights(void)
{
    Word16 energies[SWB_FENV], w_env[SWB_FENV];
    make_energies(energies, SWB_FENV);
    if (random_range(0, 14) == 0) for (int i = 0; i < SWB_FENV; i++) energies[i] = energies[0];
    memset(w_env, 0, sizeof(w_env));
    put16("energies", energies, SWB_FENV);
    freq_weights_fx(energies, w_NOR_fx, w_env, SWB_FENV);
    arrow();
    put16("w_env", w_env, SWB_FENV);
    end_line();
}

static void make_weights(Word16 *w, int n)
{
    for (int i = 0; i < n; i++) w[i] = (Word16)random_range(1500, 16384);
}

static void case_cand(void)
{
    Word16 x[DIM11], w[DIM11], index[N_CAND_TR];
    Word32 dist[N_CAND_TR];
    int table = random_range(0, 2);   /* 0: EnvCdbk11, weighted; 1: Env_TR_Cdbk1, unweighted; 2: Env_TR_Cdbk1 weighted */
    int dim = table == 0 ? DIM11 : DIM_TR1, size = table == 0 ? N_CB11 : N_CB_TR1, surv = table == 0 ? N_CAND : N_CAND_TR;
    const Word16 *codebook = table == 0 ? EnvCdbk11_fx : Env_TR_Cdbk1_fx;
    int flag = table != 1;
    make_energies(x, dim);
    if (random_range(0, 2) == 0) {   /* near a codevector so that ties and small distances occur */
        int pick = random_range(0, size - 1);
        for (int i = 0; i < dim; i++) x[i] = (Word16)(codebook[pick * dim + i] + random_range(-6, 6));
    }
    make_weights(w, dim);
    memset(index, 0, sizeof(index)); memset(dist, 0, sizeof(dist));
    put1("table", table); put16("x", x, dim); put16("w", w, dim);
    vqWithCand_w_fx(x, codebook, (Word16)dim, (Word16)size, index, (Word16)surv, dist, w, (Word16)flag);
    arrow();
    put16("index", index, surv); put32("dist", dist, surv);
    end_line();
}

static void case_simple(void)
{
    Word16 x[8], y[8], w[8];
    static const struct { const Word16 *book; int dim, size, weighted; } books[] = {
        {EnvCdbk1st_fx, DIM1ST, N_CB1ST, 1}, {EnvCdbk2nd_fx, DIM2ND, N_CB2ND, 1}, {EnvCdbk3rd_fx, DIM3RD, N_CB3RD, 1},
        {EnvCdbk4th_fx, DIM4TH, N_CB4TH, 1}, {Env_TR_Cdbk2_fx, DIM_TR2, N_CB_TR2, 0},
    };
    int which = random_range(0, 4), dim = books[which].dim, size = books[which].size;
    for (int i = 0; i < dim; i++) x[i] = (Word16)random_range(-900, 900);
    if (random_range(0, 2) == 0) {
        int pick = random_range(0, size - 1);
        for (int i = 0; i < dim; i++) x[i] = (Word16)(books[which].book[pick * dim + i] + random_range(-4, 4));
    }
    make_weights(w, dim);
    memcpy(y, x, sizeof(x));
    put1("which", which); put16("x", x, dim); put16("w", w, dim);
    {
        Word16 index = vqSimple_w_fx(y, y, books[which].book, w, (Word16)dim, (Word16)size, (Word16)books[which].weighted);
        arrow();
        put1("index", index); put16("y", y, dim);
    }
    end_line();
}

static void case_tran(void)
{
    Word16 energies[SWB_FENV_TRANS], indice[2] = {0, 0};
    for (int i = 0; i < SWB_FENV_TRANS; i++) energies[i] = (Word16)random_range(-2500, 2500);
    put16("energies", energies, SWB_FENV_TRANS);
    MSVQ_Interpol_Tran_fx(energies, indice);
    arrow();
    put16("out_energies", energies, SWB_FENV_TRANS); put16("indice", indice, 2);
    end_line();
}

static void case_msvq(void)
{
    Word16 energies[SWB_FENV], w_env[SWB_FENV], indice[5] = {0, 0, 0, 0, 0}, shown[SWB_FENV];
    make_energies(energies, SWB_FENV);
    freq_weights_fx(energies, w_NOR_fx, w_env, SWB_FENV);
    for (int i = 0; i < SWB_FENV; i++) energies[i] = (Word16)(energies[i] - Mean_env_fx[i]);
    memcpy(shown, energies, sizeof(shown));
    put16("energies", shown, SWB_FENV); put16("w_env", w_env, SWB_FENV);
    msvq_interpol_fx(energies, w_env, indice);
    arrow();
    put16("out_energies", energies, SWB_FENV); put16("indice", indice, 5);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "delay")) case_delay();
        else if (!strcmp(argv[2], "weights")) case_weights();
        else if (!strcmp(argv[2], "cand")) case_cand();
        else if (!strcmp(argv[2], "simple")) case_simple();
        else if (!strcmp(argv[2], "tran")) case_tran();
        else if (!strcmp(argv[2], "msvq")) case_msvq();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
