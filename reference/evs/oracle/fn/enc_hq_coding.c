/* Function-level oracle for the encoder's range coder and PVQ coding: lib_enc/range_enc_fx.c,
 * lib_enc/pvq_encode_fx.c, lib_enc/pvq_core_enc_fx.c, lib_com/index_pvq_opt_fx.c (mpvq_encode_vec_fx),
 * lib_com/pvq_com_fx.c (fine_gain_quant_fx).
 *
 *   corpus range COUNT SEED      a random run of rc_encode / rc_enc_bits / rc_enc_uniform then
 *                                rc_enc_finish; the indices and the coder state
 *   corpus mpvq COUNT SEED       mpvq_encode_vec_fx on a random pulse train
 *   corpus pvq_encode COUNT SEED pvq_encode_fx on a random vector (indices, y, xq, L_xq)
 *   corpus pvq_core COUNT SEED   pvq_core_enc_fx on a random band layout
 *   corpus fine_gain COUNT SEED  fine_gain_quant_fx
 */
#include "enc_hq_common.h"
#include "../../c-code/lib_enc/pvq_encode_fx.c"
#include "../../c-code/lib_enc/pvq_core_enc_fx.c"

#define MAX_OPS 24

static void case_range(void)
{
    Encoder_State_fx *st = hq_new_state();
    long long kind[MAX_OPS], a[MAX_OPS], b[MAX_OPS], c[MAX_OPS];
    int ops = random_range(1, MAX_OPS);
    int tot_bits = random_range(24, 600);
    for (int i = 0; i < ops; i++) {
        kind[i] = random_range(0, 2);
        if (kind[i] == 0) {
            /* the callers' totals stay below 2^16: the range is kept above 2^24 */
            UWord32 tot = (next_random() & 1) ? (UWord32)random_range(2, 4000) : (UWord32)random_range(2, 65535);
            UWord32 cum = next_random() % tot;
            UWord32 sym = 1 + next_random() % (tot - cum);
            if (next_random() & 1) { sym = 1 + (UWord32)(sym % 20); if (cum + sym > tot) sym = tot - cum; }
            a[i] = cum; b[i] = sym; c[i] = tot;
        } else if (kind[i] == 1) {
            int bits = random_range(1, 24);
            a[i] = next_random() & ((1u << bits) - 1); b[i] = bits; c[i] = 0;
        } else {
            UWord32 tot = (next_random() & 1) ? (UWord32)random_range(2, 300) : (UWord32)(next_random() % 0x3fffffff) + 2;
            a[i] = next_random() % tot; b[i] = 0; c[i] = tot;
        }
    }
    put1("tot_bits", tot_bits);
    put_ll("kind", kind, ops); put_ll("a", a, ops); put_ll("b", b, ops); put_ll("c", c, ops);
    rc_enc_init_fx(st, (Word16)tot_bits);
    for (int i = 0; i < ops; i++) {
        if (kind[i] == 0) rc_encode_fx(st, (UWord32)a[i], (UWord32)b[i], (UWord32)c[i]);
        else if (kind[i] == 1) rc_enc_bits_fx(st, (UWord32)a[i], (Word16)b[i]);
        else rc_enc_uniform_fx(st, (UWord32)a[i], (UWord32)c[i]);
    }
    rc_enc_finish_fx(st);
    arrow();
    put_indices(st);
    put_rc(st);
    end_line();
    free(st);
}

/* A random signed pulse train of k pulses in dim positions. */
static void random_pulses(Word16 *y, int dim, int k)
{
    memset(y, 0, 64 * sizeof(Word16));
    for (int p = 0; p < k; p++) {
        int pos = (next_random() & 1) ? random_range(0, dim - 1) : (int)(next_random() % (unsigned)(dim < 3 ? dim : 3));
        y[pos] += (next_random() & 1) ? 1 : -1;
        /* keep a position's pulses of one sign: an MPVQ vector has one sign per position */
        if (y[pos] == 0) y[pos] = (next_random() & 1) ? 1 : -1;
    }
}

static int pulses_total(const Word16 *y, int dim)
{
    int k = 0;
    for (int i = 0; i < dim; i++) k += abs(y[i]);
    return k;
}

static void case_mpvq(void)
{
    Word16 y[64];
    int dim, k;
    PvqEntry_fx entry;
    int pick = random_range(0, 5);
    dim = pick < 3 ? random_range(1, 5) : pick == 3 ? random_range(6, 16) : random_range(17, 64);
    k = dim <= 5 ? random_range(1, 80) : dim <= 16 ? random_range(1, 24) : random_range(1, 8);
    random_pulses(y, dim, k);
    k = pulses_total(y, dim);
    put1("dim", dim); put1("k", k); put16("y", y, dim);
    entry = mpvq_encode_vec_fx(y, (Word16)dim, (Word16)k);
    arrow();
    put1("lead_sign_ind", entry.lead_sign_ind); put1("index", (unsigned)entry.index); put1("size", (unsigned)entry.size);
    put1("out_dim", entry.dim); put1("out_k", entry.k_val);
    end_line();
}

static void random_band(Word16 *x, int dim)
{
    int style = random_range(0, 3);
    for (int i = 0; i < dim; i++) {
        if (style == 0) x[i] = (Word16)random_range(-4096, 4096);
        else if (style == 1) x[i] = (Word16)(random_range(0, 5) == 0 ? random_range(-8000, 8000) : random_range(-300, 300));
        else if (style == 2) x[i] = (Word16)(i == dim / 2 ? 7000 : random_range(-40, 40));
        else x[i] = (Word16)(random_range(0, 3) ? 0 : random_range(-2000, 2000));
    }
}

static void case_pvq_encode(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word16 x[64], y[64], xq[64];
    Word32 L_xq[64];
    int pick = random_range(0, 5);
    int dim = pick < 3 ? random_range(1, 5) : pick == 3 ? random_range(6, 16) : random_range(17, 64);
    int pulses = dim <= 5 ? random_range(1, 200) : dim <= 16 ? random_range(1, 24) : random_range(1, 8);
    int neg_gain = random_range(0, 7) == 0 ? 0 : -random_range(2000, 32768);
    random_band(x, dim);
    put1("dim", dim); put1("pulses", pulses); put1("neg_gain", neg_gain); put16("x", x, dim);
    rc_enc_init_fx(st, 2000);
    memset(y, 0, sizeof(y)); memset(xq, 0, sizeof(xq)); memset(L_xq, 0, sizeof(L_xq));
    pvq_encode_fx(st, x, y, xq, L_xq, (Word16)pulses, (Word16)dim, (Word16)neg_gain);
    arrow();
    put16("y", y, dim); put16("xq", xq, dim); put32("l_xq", L_xq, dim);
    put_indices(st); put_rc(st);
    end_line();
    free(st);
}

static const int band_sizes[] = {8, 16, 24, 32, 48, 64, 80, 96};

static void case_pvq_core(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word16 coefs_norm[960], coefs_quant[960], sfm_start[NB_SFM], sfm_end[NB_SFM], sfmsize[NB_SFM];
    Word16 R[NB_SFM], Rs[NB_SFM], npulses[NB_SFM], maxpulse[NB_SFM], Q_coefs = 12;
    int nb_sfm = random_range(1, 8), pos = 0, total_bits = 0;
    int core = (next_random() & 1) ? ACELP_CORE : HQ_CORE;
    memset(coefs_norm, 0, sizeof(coefs_norm)); memset(coefs_quant, 0, sizeof(coefs_quant));
    for (int b = 0; b < nb_sfm; b++) {
        int size = band_sizes[random_range(0, 7)];
        int band_bits = random_range(0, 5) == 0 ? 0 : random_range(6, 3 * size / 2 + 8);
        sfmsize[b] = (Word16)size; sfm_start[b] = (Word16)pos; sfm_end[b] = (Word16)(pos + size);
        random_band(&coefs_norm[pos], size);
        R[b] = (Word16)(8 * band_bits + random_range(0, 7));
        Rs[b] = R[b];
        npulses[b] = 0; maxpulse[b] = 0;
        total_bits += band_bits;
        pos += size;
    }
    Word16 bits_tot = (Word16)(total_bits + 12 + nb_sfm * (core == HQ_CORE ? 4 : 0));
    put1("core", core); put1("nb_sfm", nb_sfm); put1("bits_tot", bits_tot); put1("q_coefs", Q_coefs);
    put16("sfm_start", sfm_start, nb_sfm); put16("sfm_end", sfm_end, nb_sfm); put16("sfmsize", sfmsize, nb_sfm);
    put16("r", R, nb_sfm); put16("coefs_norm", coefs_norm, pos);
    rc_enc_init_fx(st, 0);
    Word16 bits = pvq_core_enc_fx(st, coefs_norm, coefs_quant, &Q_coefs, bits_tot, (Word16)nb_sfm, sfm_start, sfm_end, sfmsize,
                                  R, Rs, npulses, maxpulse, (Word16)core);
    arrow();
    put1("bits", bits); put1("out_q_coefs", Q_coefs);
    put16("out_r", R, nb_sfm); put16("rs", Rs, nb_sfm); put16("npulses", npulses, nb_sfm); put16("maxpulse", maxpulse, nb_sfm);
    put16("coefs_quant", coefs_quant, pos);
    put_indices(st); put_rc(st);
    end_line();
    free(st);
}

static void case_fine_gain(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word16 ord[NB_SFM], gain_bits[NB_SFM], fg_pred[NB_SFM], gopt[NB_SFM];
    int num = random_range(1, 12);
    for (int i = 0; i < num; i++) {
        ord[i] = (Word16)(num - 1 - i);
        gain_bits[i] = (Word16)random_range(0, 5);
        fg_pred[i] = (Word16)(random_range(0, 6) == 0 ? 0 : random_range(200, 16000));
        gopt[i] = (Word16)random_range(100, 20000);
    }
    put1("num", num); put16("ord", ord, num); put16("gain_bits", gain_bits, num); put16("fg_pred", fg_pred, num); put16("gopt", gopt, num);
    fine_gain_quant_fx(st, ord, (Word16)num, gain_bits, fg_pred, gopt);
    arrow();
    put16("out_fg_pred", fg_pred, num);
    put_indices(st);
    end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "range")) case_range();
        else if (!strcmp(argv[2], "mpvq")) case_mpvq();
        else if (!strcmp(argv[2], "pvq_encode")) case_pvq_encode();
        else if (!strcmp(argv[2], "pvq_core")) case_pvq_core();
        else if (!strcmp(argv[2], "fine_gain")) case_fine_gain();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
