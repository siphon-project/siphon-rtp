/* Function-level oracle for the variable-rate (AVQ) LPC quantiser and the TCX LPC quantiser:
 *   lib_enc/re8_cod_fx.c (re8_cod_fx, which runs re8_vor_fx / re8_compute_base_index_fx),
 *   lib_enc/avq_cod_fx.c (AVQ_cod_lpc), lib_enc/vlpc_1st_cod.c, lib_enc/vlpc_2st_cod.c,
 *   lib_enc/qlpc_avq.c (qlpc_avq, encode_lpc_avq), lib_enc/lsf_msvq_ma_enc.c (msvq_enc, Q_lsf_tcxlpc),
 *   lib_enc/qlpc_stoch.c (lpc_quantization with lpcQuantization == 0).
 *
 * Inputs stay in the domain the encoder produces: ordered LSFs on the 14Q1*1.28 scale (0..16384),
 * AVQ vectors that come out of the lattice search of a 5Q10 residual, codebook-near LSFs so that
 * both the "residual below 8.0" and the quantised branches of the second stage run.
 *
 *   corpus re8_cod | avq_cod_lpc | vlpc_1st_cod | vlpc_2st_cod | qlpc_avq | encode_lpc_avq |
 *          msvq_enc | q_lsf_tcxlpc | lpc_quantization_avq   COUNT SEED
 */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "rom_enc_fx.h"
#include "cnst_fx.h"
#include "stat_enc_fx.h"

extern const Word16 dico_lsf_abs_8b[];

#define LIST_SLOTS 40
#define INDEX_WORDS NPRM_LPC_NEW
static Indice_fx list_storage[MAX_NUM_INDICES];

static const Word32 core_rates[] = {12800, 16000, 25600, 32000};

static Encoder_State_fx *new_state(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    memset(list_storage, 0, sizeof(list_storage));
    st->ind_list_fx = list_storage;
    reset_indices_enc_fx(st);
    return st;
}

static void put_list(const Encoder_State_fx *st)
{
    printf(" value=");
    for (int i = 0; i < LIST_SLOTS; i++) printf(i ? ",%u" : "%u", (unsigned)st->ind_list_fx[i].value);
    printf(" nb_bits=");
    for (int i = 0; i < LIST_SLOTS; i++) printf(i ? ",%d" : "%d", st->ind_list_fx[i].nb_bits);
    put1("next_ind", st->next_ind_fx); put1("last_ind", st->last_ind_fx);
    put1("nb_bits_tot", st->nb_bits_tot_fx);
}

/* Ordered LSFs (14Q1*1.28) up to `top`, at least `gap` apart. */
static void random_lsf(Word16 *lsf, int top, int gap)
{
    int room = top - gap * (M + 1);
    int cuts[M];
    for (int i = 0; i < M; i++) cuts[i] = random_range(0, room);
    for (int i = 0; i < M; i++)
        for (int j = i + 1; j < M; j++)
            if (cuts[j] < cuts[i]) { int t = cuts[i]; cuts[i] = cuts[j]; cuts[j] = t; }
    for (int i = 0; i < M; i++) lsf[i] = (Word16)(cuts[i] + gap * (i + 1));
}

/* A codebook vector of the first stage plus noise of the given amplitude, kept ordered and in range. */
static void near_codebook(Word16 *lsf, int noise)
{
    int entry = random_range(0, 255);
    for (int i = 0; i < M; i++) {
        int value = dico_lsf_abs_8b[entry * M + i] + (noise ? random_range(-noise, noise) : 0);
        int low = i ? lsf[i - 1] + 20 : 20;
        if (value < low) value = low;
        lsf[i] = (Word16)value;
    }
    for (int i = M - 1; i >= 0; i--) {
        int high = 16300 - 20 * (M - 1 - i);
        if (lsf[i] > high) lsf[i] = (Word16)high;
    }
}

static void random_bins(Word32 *bins, int n)
{
    int magnitude = random_range(0, 3);
    for (int i = 0; i < n; i++) {
        Word32 value = (Word32)(next_random() >> random_range(1, 20));
        if (magnitude == 0) value = random_range(0, 5);
        bins[i] = value;
    }
}

static const int noise_classes[] = {0, 3, 30, 300, 1500};

/* A 5Q10 vector of `n` values of a magnitude class (the residual of the second stage is limited to
 * +-(32767-1024-2048)). */
static void random_residual(Word16 *x, int n)
{
    static const int magnitudes[] = {40, 400, 4000, 29695};
    int magnitude = magnitudes[random_range(0, 3)];
    if (random_range(0, 4) == 0) {
        /* an onset: a few lines at full scale, the rest small (the lattice point can fall outside the
         * subquantisers) */
        for (int i = 0; i < n; i++) x[i] = (Word16)random_range(-magnitude / 20, magnitude / 20);
        for (int spikes = random_range(1, 3); spikes > 0; spikes--)
            x[random_range(0, n - 1)] = (Word16)(random_range(0, 1) ? 29695 : -29695);
        return;
    }
    for (int i = 0; i < n; i++) {
        int m = random_range(0, 3) == 0 ? magnitude : random_range(0, magnitude);
        x[i] = (Word16)(random_range(0, 1) ? m : -m);
    }
}

static void case_re8_cod(void)
{
    Word16 nvec[8], c[8], x_in[8], k[8] = {0}, n = 0x5555;
    UWord16 index = 0xBEEF;
    Word32 x1[8];
    random_residual(nvec, 8);
    for (int i = 0; i < 8; i++) x1[i] = L_mult(nvec[i], 1 << 4);
    if (random_range(0, 5) == 0) {
        /* Stress beyond what the LPC residual reaches (lattice points of thousands per axis): the lattice
         * search runs out of subquantisers there, which exercises the "not found" safeguard. */
        int bits = random_range(22, 30);
        for (int i = 0; i < 8; i++) x1[i] = (Word32)random_range(-(1 << bits), 1 << bits);
    }
    re8_PPV_fx(x1, c);
    memcpy(x_in, c, sizeof(c));
    put16("x", x_in, 8);
    re8_cod_fx(c, &n, &index, k);
    arrow(); put16("x_out", c, 8); put1("n", n); put_u16("i", &index, 1); put16("k", k, 8); end_line();
}

static void case_avq_cod_lpc(void)
{
    Word16 nvec[16], nvecq[16], indx[80];
    random_residual(nvec, 16);
    memset(nvecq, 0x55, sizeof(nvecq)); memset(indx, 0x55, sizeof(indx));
    put16("nvec", nvec, 16);
    AVQ_cod_lpc(nvec, nvecq, indx, 2);
    arrow(); put16("nvecq", nvecq, 16); put16("indx", indx, 80); end_line();
}

static void case_vlpc_1st_cod(void)
{
    Word16 lsf[M], lsfq[M], wout[M];
    Word16 rf_mode = (Word16)random_range(0, 1);
    if (random_range(0, 1)) random_lsf(lsf, 16300, random_range(0, 2) * 40 + 20);
    else near_codebook(lsf, noise_classes[random_range(0, 4)]);
    if (random_range(0, 20) == 0) lsf[0] = 0;
    memset(lsfq, 0x55, sizeof(lsfq)); memset(wout, 0x55, sizeof(wout));
    put16("lsf", lsf, M); put1("rf_mode", rf_mode);
    Word16 index = vlpc_1st_cod(lsf, lsfq, wout, rf_mode);
    arrow(); put1("index", index); put16("lsfq", lsfq, M); put16("wout", wout, M); end_line();
}

static void case_vlpc_2st_cod(void)
{
    Word16 lsf[M], lsfq[M], indx[80], dummy[M];
    Word16 mode = (Word16)(random_range(0, 1) ? 0 : 3);
    Word32 sr_core = core_rates[random_range(0, 3)];
    near_codebook(lsf, noise_classes[random_range(0, 4)]);
    if (mode == 0) {
        vlpc_1st_cod(lsf, lsfq, dummy, 0);
    } else {
        for (int i = 0; i < M; i++) {
            int value = lsf[i] + random_range(-300, 300);
            if (value < 20) value = 20;
            lsfq[i] = (Word16)value;
        }
        for (int i = 1; i < M; i++) if (lsfq[i] < lsfq[i - 1] + 20) lsfq[i] = (Word16)(lsfq[i - 1] + 20);
        for (int i = M - 1; i >= 0; i--) {
            int high = 16300 - 20 * (M - 1 - i);
            if (lsfq[i] > high) lsfq[i] = (Word16)high;
        }
    }
    memset(indx, 0x55, sizeof(indx));
    put16("lsf", lsf, M); put16("lsfq", lsfq, M); put1("mode", mode); put1("sr_core", sr_core);
    Word16 nbits = vlpc_2st_cod(lsf, lsfq, indx, mode, sr_core);
    arrow(); put1("nbits", nbits); put16("lsfq_out", lsfq, M); put16("indx", indx, 80); end_line();
}

/* The LSF pair of a frame: the frame end and the middle (the latter used for TCX10 only). */
static void random_lsf_pair(Word16 *lsf, Word16 *lsfmid)
{
    int noise = noise_classes[random_range(0, 4)];
    near_codebook(lsf, noise);
    for (int i = 0; i < M; i++) lsfmid[i] = lsf[i];
    int mid_noise = noise_classes[random_range(0, 4)];
    for (int i = 0; i < M; i++) {
        int value = lsf[i] + (mid_noise ? random_range(-mid_noise, mid_noise) : 0);
        int low = i ? lsfmid[i - 1] + 20 : 20;
        if (value < low) value = low;
        lsfmid[i] = (Word16)value;
    }
    for (int i = M - 1; i >= 0; i--) {
        int high = 16300 - 20 * (M - 1 - i);
        if (lsfmid[i] > high) lsfmid[i] = (Word16)high;
    }
}

static void case_qlpc_avq(void)
{
    Word16 lsf[M], lsfmid[M], lsf_q[M], lsfmid_q[M], index[INDEX_WORDS], nb_indices = 0x5555, nbbits[2];
    Word16 core = (Word16)random_range(1, 2);
    Word32 sr_core = core_rates[random_range(0, 3)];
    random_lsf_pair(lsf, lsfmid);
    memset(lsf_q, 0x55, sizeof(lsf_q)); memset(lsfmid_q, 0x55, sizeof(lsfmid_q));
    memset(index, 0x55, sizeof(index)); memset(nbbits, 0x55, sizeof(nbbits));
    put16("lsf", lsf, M); put16("lsfmid", lsfmid, M); put1("core", core); put1("sr_core", sr_core);
    qlpc_avq(lsf, lsfmid, lsf_q, lsfmid_q, index, &nb_indices, nbbits, core, sr_core);
    arrow(); put16("lsf_q", lsf_q, M); put16("lsfmid_q", lsfmid_q, M); put16("index", index, INDEX_WORDS);
    put1("nb_indices", nb_indices); put16("nbbits", nbbits, 2); end_line();
}

static void case_encode_lpc_avq(void)
{
    Encoder_State_fx *st = new_state();
    Word16 lsf[M], lsfmid[M], lsf_q[M], lsfmid_q[M], index[INDEX_WORDS], nb_indices = 0, nbbits[2];
    Word16 core = (Word16)random_range(1, 2);
    Word16 numlpc = (Word16)(core == 2 ? 2 : 1);
    Word16 mode = (Word16)random_range(0, 1);
    Word32 sr_core = core_rates[random_range(0, 3)];
    random_lsf_pair(lsf, lsfmid);
    memset(index, 0, sizeof(index));
    qlpc_avq(lsf, lsfmid, lsf_q, lsfmid_q, index, &nb_indices, nbbits, core, sr_core);
    put16("param", index, INDEX_WORDS); put1("numlpc", numlpc); put1("mode", mode);
    Word16 bits = encode_lpc_avq(st, numlpc, index, mode);
    arrow(); put1("bits", bits); put_list(st); end_line();
    free(st);
}

static void case_msvq_enc(void)
{
    Word16 u[M], w[M], idx[3] = {0x5555, 0x5555, 0x5555};
    int kind = random_range(0, 3) == 0;            /* 0: the three stages, 1: the extra stage */
    int nb = random_range(0, 1), cdk = random_range(0, 1);
    Word16 max_c = (Word16)(random_range(0, 4) == 0 ? 6 : kMaxC);
    int spread = random_range(0, 2) == 0 ? 3000 : 600;
    int flavour = random_range(0, 8);
    for (int i = 0; i < M; i++) {
        u[i] = (Word16)random_range(-spread, spread);
        w[i] = (Word16)random_range(20, random_range(0, 3) == 0 ? 20000 : 4000);
        /* Ties between candidates (a zero or a one-step target: every row scores alike) and saturating
         * distances (full-scale target and weights): the search must keep its order there too. */
        if (flavour == 0) u[i] = 0;
        else if (flavour == 1) u[i] = (Word16)random_range(-1, 1);
        else if (flavour == 3) { u[i] = (Word16)(random_range(0, 1) ? random_range(6000, 9000) : -random_range(6000, 9000)); w[i] = (Word16)random_range(9000, 16000); }
        else if (flavour == 2) { u[i] = (Word16)(random_range(0, 1) ? 32767 : -32768); w[i] = (Word16)random_range(20000, 32767); }
    }
    put16("u", u, M); put16("w", w, M); put1("kind", kind); put1("nb", nb); put1("cdk", cdk); put1("max_c", max_c);
    if (kind == 0)
        msvq_enc(lsf_codebook[nb][cdk], lsf_dims, lsf_offs, u, lsf_numlevels, max_c, TCXLPC_NUMSTAGES, w, M, M, idx);
    else
        msvq_enc(lsf_ind_codebook[nb][cdk], lsf_ind_dims, lsf_ind_offs, u, lsf_ind_numlevels, max_c,
                 TCXLPC_IND_NUMSTAGES, w, M, M, idx);
    arrow(); put16("idx", idx, 3); end_line();
}

static void case_q_lsf_tcxlpc(void)
{
    Word16 lsf[M], lsf_q[M], lsp_q_ind[M], indices[5], mem_ma[M];
    Word32 bins[L_FFT];
    Word16 narrowband = (Word16)random_range(0, 1), cdk = (Word16)random_range(0, 1);
    Word16 coder_type = (Word16)random_range(0, 5), q_ener = (Word16)random_range(6, 16);
    int with_ind = random_range(0, 1);
    if (random_range(0, 5) == 0) {
        /* a tight cluster of LSFs: the quantised vector can come out closer than the reorder gap */
        int base = random_range(100, 6000);
        for (int i = 0; i < M; i++) lsf[i] = (Word16)(base + (40 + random_range(0, 60)) * i);
    } else if (random_range(0, 1)) {
        random_lsf(lsf, 16300, random_range(0, 2) * 40 + 40);
    } else {
        int noise = random_range(0, 1) ? 250 : 1200;
        for (int i = 0; i < M; i++) {
            int value = lsf_means[narrowband][i] + random_range(-noise, noise);
            int low = i ? lsf[i - 1] + 40 : 40;
            lsf[i] = (Word16)(value < low ? low : value);
        }
        for (int i = M - 1; i >= 0; i--) {
            int high = 16300 - 40 * (M - 1 - i);
            if (lsf[i] > high) lsf[i] = (Word16)high;
        }
    }
    for (int i = 0; i < M; i++) mem_ma[i] = (Word16)random_range(-300, 300);
    random_bins(bins, L_FFT);
    memset(lsf_q, 0x55, sizeof(lsf_q)); memset(lsp_q_ind, 0x55, sizeof(lsp_q_ind));
    memset(indices, 0x55, sizeof(indices));
    put16("lsf", lsf, M); put16("mem_ma", mem_ma, M); put32("bins", bins, L_FFT);
    put1("narrowband", narrowband); put1("cdk", cdk); put1("coder_type", coder_type); put1("q_ener", q_ener);
    put1("with_ind", with_ind);
    Word16 count = Q_lsf_tcxlpc(lsf, lsf_q, with_ind ? lsp_q_ind : NULL, indices, M, narrowband, cdk, mem_ma,
                                coder_type, bins, q_ener);
    arrow(); put1("count", count); put16("lsf_out", lsf, M); put16("lsf_q", lsf_q, M);
    put16("lsp_q_ind", lsp_q_ind, M); put16("indices", indices, 5); end_line();
}

static void case_lpc_quantization_avq(void)
{
    static Encoder_State_fx state, before;
    Encoder_State_fx *st = &state;
    Word16 lsf_in[M], lsfmid_in[M], lsp[M], lspmid[M];
    Word16 lsp_q[M], lsf_q[M], lspmid_q[M], lspq_ind[M];
    Word16 param_lpc[NPRM_LPC_NEW], bits_param_lpc[10], nbits_lpc[2], no_param_lpc = 0x5555;
    Word16 core = (Word16)random_range(1, 2);
    memset(st, 0, sizeof(*st));
    memset(list_storage, 0, sizeof(list_storage));
    st->ind_list_fx = list_storage;
    reset_indices_enc_fx(st);
    st->sr_core = core_rates[random_range(0, 3)];
    for (int i = 0; i < 6; i++) st->clip_var_fx[i] = (Word16)random_range(0, 400);
    st->seed_acelp = (Word16)0x1234;
    random_lsf_pair(lsf_in, lsfmid_in);
    E_LPC_lsf_lsp_conversion(lsf_in, lsp, M);
    E_LPC_lsf_lsp_conversion(lsfmid_in, lspmid, M);
    Word16 coder_type = (Word16)random_range(0, 5);
    Word8 narrow = (Word8)random_range(0, 1);
    Word8 mid_lpc = (Word8)random_range(0, 1);
    int with_ind = random_range(0, 1);
    Word16 q_ener = (Word16)random_range(6, 16);

    put1("sr_core", st->sr_core); put16("clip_var", st->clip_var_fx, 6);
    put16("lsp", lsp, M); put16("lspmid", lspmid, M);
    put1("core", core); put1("coder_type", coder_type); put1("narrow", narrow); put1("mid_lpc", mid_lpc);
    put1("with_ind", with_ind); put1("q_ener", q_ener);

    memset(lsp_q, 0x55, sizeof(lsp_q)); memset(lsf_q, 0x55, sizeof(lsf_q)); memset(lspmid_q, 0x55, sizeof(lspmid_q));
    memset(lspq_ind, 0x55, sizeof(lspq_ind)); memset(param_lpc, 0x55, sizeof(param_lpc));
    memset(bits_param_lpc, 0x55, sizeof(bits_param_lpc)); memset(nbits_lpc, 0x55, sizeof(nbits_lpc));
    memcpy(&before, st, sizeof(before));
    lpc_quantization(st, core, 0, st->lsf_old_fx, lsp, lspmid, lsp_q, lsf_q, lspmid_q, with_ind ? lspq_ind : NULL,
                     st->clip_var_fx, st->mem_MA_fx, st->mem_AR_fx, narrow, coder_type, mid_lpc, param_lpc,
                     nbits_lpc, bits_param_lpc, &no_param_lpc, &st->seed_acelp, st->Bin_E_fx, st->Bin_E_old_fx,
                     q_ener);

    /* Everything but the fields printed below must be unchanged. */
    memcpy(before.clip_var_fx, st->clip_var_fx, sizeof(st->clip_var_fx));
    before.seed_acelp = st->seed_acelp;
    if (memcmp(&before, st, sizeof(before)) != 0) {
        fprintf(stderr, "lpc_quantization (AVQ) changed a field the oracle does not list\n");
        exit(3);
    }

    arrow();
    put16("lsp_q", lsp_q, M); put16("lsf_q", lsf_q, M); put16("lspmid_q", lspmid_q, M); put16("lspq_ind", lspq_ind, M);
    put16("param_lpc", param_lpc, NPRM_LPC_NEW); put16("bits_param_lpc", bits_param_lpc, 10);
    put16("nbits_lpc", nbits_lpc, 2); put1("no_param_lpc", no_param_lpc);
    put16("out_clip_var", st->clip_var_fx, 6); put1("out_seed_acelp", st->seed_acelp);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    const char *function = argv[2];
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(function, "re8_cod")) case_re8_cod();
        else if (!strcmp(function, "avq_cod_lpc")) case_avq_cod_lpc();
        else if (!strcmp(function, "vlpc_1st_cod")) case_vlpc_1st_cod();
        else if (!strcmp(function, "vlpc_2st_cod")) case_vlpc_2st_cod();
        else if (!strcmp(function, "qlpc_avq")) case_qlpc_avq();
        else if (!strcmp(function, "encode_lpc_avq")) case_encode_lpc_avq();
        else if (!strcmp(function, "msvq_enc")) case_msvq_enc();
        else if (!strcmp(function, "q_lsf_tcxlpc")) case_q_lsf_tcxlpc();
        else if (!strcmp(function, "lpc_quantization_avq")) case_lpc_quantization_avq();
        else { fprintf(stderr, "unknown function %s\n", function); return 2; }
    }
    return 0;
}
