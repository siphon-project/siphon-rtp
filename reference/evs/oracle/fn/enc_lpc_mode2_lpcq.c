/* Function-level oracle for lib_enc/qlpc_stoch.c (lpc_quantization, low-rate quantiser) and
 * lib_enc/lsf_msvq_ma_enc.c (midlsf_enc, lsf_msvq_ma_encprm, lsf_bctcvq_encprm, enc_lsf_tcxlpc).
 *
 * lpc_quantization runs on an Encoder_State_fx built with calloc whose quantiser structures are
 * those of init_lvq_fx; the inputs are drawn from the domain the encoder produces (ordered LSFs of
 * both internal sampling rates, positive bin energies, the rate, bandwidth and coder type
 * combinations of the bit rate table). After the call the harness checks that nothing but the
 * listed fields changed (a byte comparison of the state), so the Rust side can compare exactly those.
 *
 *   corpus lpc_quantization COUNT SEED | midlsf_enc | lsf_msvq_ma_encprm | lsf_bctcvq_encprm | enc_lsf_tcxlpc
 */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "cnst_fx.h"
#include "stat_enc_fx.h"

#define LIST_SLOTS 24
static Indice_fx list_storage[MAX_NUM_INDICES];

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

/* Ordered LSFs (x2.56) up to `top`, at least `gap` apart. */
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

static void random_bins(Word32 *bins, int n)
{
    int magnitude = random_range(0, 3);
    for (int i = 0; i < n; i++) {
        Word32 value = (Word32)(next_random() >> random_range(1, 20));
        if (magnitude == 0) value = random_range(0, 5);
        bins[i] = value;
    }
}

static const Word32 rates[] = {7200, 8000, 9600, 13200, 16400, 24400, 32000, 2400};

static void case_lpc_quantization(void)
{
    static Encoder_State_fx state, before;
    Encoder_State_fx *st = &state;
    Word16 lsf_in[M], lsfmid_in[M], lsp[M], lspmid[M];
    Word16 lsp_q[M], lsf_q[M], lspmid_q[M], lspq_ind[M];
    Word16 param_lpc[12], bits_param_lpc[12], nbits_lpc = 0x5555, no_param_lpc = 0x5555;
    /* The internal rate follows the bit rate: 12.8 kHz up to 13.2 kbit/s (and for NB), 16 kHz above. */
    Word32 rate = rates[random_range(0, 6)];
    int wide = rate > 13200;
    int top = wide ? 20400 : 16300;
    memset(st, 0, sizeof(*st));
    memset(list_storage, 0, sizeof(list_storage));
    st->ind_list_fx = list_storage;
    reset_indices_enc_fx(st);
    init_lvq_fx(st->offset_scale1_fx, st->offset_scale2_fx, st->offset_scale1_p_fx, st->offset_scale2_p_fx,
                st->no_scales_fx, st->no_scales_p_fx);
    st->sr_core = wide ? 16000 : 12800;
    st->L_frame_fx = wide ? 320 : 256;
    st->tc_cnt_fx = (Word16)(random_range(0, 3) == 0 ? random_range(0, 3) : 0);
    st->last_core_brate_fx = random_range(0, 4) == 0 ? 2400 : rates[random_range(0, 6)];
    st->next_force_safety_net_fx = (Word16)(random_range(0, 5) == 0);
    st->Opt_RF_ON = (Word16)(random_range(0, 4) == 0);
    st->rate_switching_reset = (Word16)(random_range(0, 9) == 0);
    st->bwidth_fx = (Word16)(wide ? random_range(1, 3) : random_range(0, 3));
    /* A SID frame (core rate 2400) is not quantised here: lsf_end_enc_fx leaves no_indices unset for it. */
    st->core_brate_fx = rate;
    st->total_brate_fx = rate;
    st->streaklimit_fx = (Word16)random_range(20000, 32767);
    st->pstreaklen_fx = (Word16)random_range(0, 12);
    random_lsf(st->mem_AR_fx, top, 100);
    for (int i = 0; i < M; i++) st->mem_MA_fx[i] = (Word16)random_range(-300, 300);
    random_bins(st->Bin_E_fx, 2 * L_FFT / 2);
    random_bins(st->Bin_E_old_fx, L_FFT / 2);
    random_lsf(st->lsf_old_fx, top, 100);
    for (int i = 0; i < 6; i++) st->clip_var_fx[i] = (Word16)random_range(0, 400);
    st->seed_acelp = (Word16)0x1234;
    st->clas_fx = (Word16)random_range(0, 7);
    st->last_coder_type_fx = (Word16)random_range(0, 5);
    st->stab_fac_fx = (Word16)random_range(0, 32767);
    random_lsf(st->lsf_adaptive_mean_fx, top, 100);

    random_lsf(lsf_in, top, 60 + 40 * random_range(0, 3));
    for (int i = 0; i < M; i++) lsfmid_in[i] = (Word16)((lsf_in[i] + st->lsf_old_fx[i]) / 2 + random_range(-60, 60));
    lsf2lsp_fx(lsf_in, lsp, M, st->sr_core);
    lsf2lsp_fx(lsfmid_in, lspmid, M, st->sr_core);

    Word16 core = (Word16)(random_range(0, 1) ? 0 : 3);
    Word16 coder_type = (Word16)random_range(0, 5);
    Word8 narrow = (Word8)(!wide && random_range(0, 5) == 0);
    Word8 mid_lpc = (Word8)random_range(0, 1);
    int with_ind = random_range(0, 1);
    Word16 q_ener = (Word16)random_range(6, 16);

    put1("sr_core", st->sr_core); put1("l_frame", st->L_frame_fx); put1("tc_cnt", st->tc_cnt_fx);
    put1("last_core_brate", st->last_core_brate_fx); put1("next_force_sf", st->next_force_safety_net_fx);
    put1("opt_rf_on", st->Opt_RF_ON); put1("rate_switching_reset", st->rate_switching_reset);
    put1("bwidth", st->bwidth_fx); put1("core_brate", st->core_brate_fx); put1("total_brate", st->total_brate_fx);
    put1("streaklimit", st->streaklimit_fx); put1("pstreaklen", st->pstreaklen_fx);
    put16("mem_ar", st->mem_AR_fx, M); put16("mem_ma", st->mem_MA_fx, M);
    put32("bin_e", st->Bin_E_fx, L_FFT); put32("bin_e_old", st->Bin_E_old_fx, L_FFT / 2);
    put16("lsf_old", st->lsf_old_fx, M); put16("clip_var", st->clip_var_fx, 6);
    put1("seed_acelp", st->seed_acelp); put1("clas", st->clas_fx); put1("last_coder_type", st->last_coder_type_fx);
    put1("stab_fac", st->stab_fac_fx); put16("lsf_adaptive_mean", st->lsf_adaptive_mean_fx, M);
    put16("lsp", lsp, M); put16("lspmid", lspmid, M);
    put1("core", core); put1("coder_type", coder_type); put1("narrow", narrow); put1("mid_lpc", mid_lpc);
    put1("with_ind", with_ind); put1("q_ener", q_ener);

    memset(lsp_q, 0x55, sizeof(lsp_q)); memset(lsf_q, 0x55, sizeof(lsf_q)); memset(lspmid_q, 0x55, sizeof(lspmid_q));
    memset(lspq_ind, 0x55, sizeof(lspq_ind)); memset(param_lpc, 0x55, sizeof(param_lpc));
    memset(bits_param_lpc, 0x55, sizeof(bits_param_lpc));
    memcpy(&before, st, sizeof(before));
    lpc_quantization(st, core, 1, st->lsf_old_fx, lsp, lspmid, lsp_q, lsf_q, lspmid_q, with_ind ? lspq_ind : NULL,
                     st->clip_var_fx, st->mem_MA_fx, st->mem_AR_fx, narrow, coder_type, mid_lpc, param_lpc,
                     &nbits_lpc, bits_param_lpc, &no_param_lpc, &st->seed_acelp, st->Bin_E_fx, st->Bin_E_old_fx,
                     q_ener);

    /* Everything but the fields printed below must be unchanged. */
    memcpy(before.clip_var_fx, st->clip_var_fx, sizeof(st->clip_var_fx));
    before.next_force_safety_net_fx = st->next_force_safety_net_fx;
    memcpy(before.mem_AR_fx, st->mem_AR_fx, sizeof(st->mem_AR_fx));
    memcpy(before.mem_MA_fx, st->mem_MA_fx, sizeof(st->mem_MA_fx));
    before.streaklimit_fx = st->streaklimit_fx;
    before.pstreaklen_fx = st->pstreaklen_fx;
    before.seed_acelp = st->seed_acelp;
    before.next_ind_fx = st->next_ind_fx;
    before.last_ind_fx = st->last_ind_fx;
    before.nb_bits_tot_fx = st->nb_bits_tot_fx;
    if (memcmp(&before, st, sizeof(before)) != 0) {
        fprintf(stderr, "lpc_quantization changed a field the oracle does not list\n");
        exit(3);
    }

    arrow();
    put16("lsp_q", lsp_q, M); put16("lsf_q", lsf_q, M); put16("lspmid_q", lspmid_q, M); put16("lspq_ind", lspq_ind, M);
    put16("param_lpc", param_lpc, 12); put16("bits_param_lpc", bits_param_lpc, 12);
    put1("nbits_lpc", nbits_lpc); put1("no_param_lpc", no_param_lpc);
    put16("out_clip_var", st->clip_var_fx, 6); put1("out_next_force_sf", st->next_force_safety_net_fx);
    put16("out_mem_ar", st->mem_AR_fx, M); put16("out_mem_ma", st->mem_MA_fx, M);
    put1("out_streaklimit", st->streaklimit_fx); put1("out_pstreaklen", st->pstreaklen_fx);
    put1("out_seed_acelp", st->seed_acelp);
    put_list(st);
    end_line();
}

static void case_midlsf_enc(void)
{
    Word16 qlsf0[M], qlsf1[M], lsf[M], idx = 0x5555;
    Word32 bins[L_FFT / 2];
    int wide = random_range(0, 1);
    int top = wide ? 20400 : 16300;
    random_lsf(qlsf0, top, 100);
    random_lsf(qlsf1, top, 100);
    for (int i = 0; i < M; i++) lsf[i] = (Word16)((qlsf0[i] + qlsf1[i]) / 2 + random_range(-80, 80));
    random_bins(bins, L_FFT / 2);
    Word16 q_ener = (Word16)random_range(6, 16), coder_type = (Word16)random_range(0, 5);
    Word8 narrow = (Word8)(!wide && random_range(0, 3) == 0);
    Word32 sr_core = wide ? 16000 : 12800;
    put16("qlsf0", qlsf0, M); put16("qlsf1", qlsf1, M); put16("lsf", lsf, M); put32("bins", bins, L_FFT / 2);
    put1("q_ener", q_ener); put1("coder_type", coder_type); put1("narrow", narrow); put1("sr_core", sr_core);
    midlsf_enc(qlsf0, qlsf1, lsf, &idx, M, bins, q_ener, narrow, sr_core, coder_type);
    arrow(); put1("idx", idx); end_line();
}

static void random_indices(Word16 *param, Word16 *bits, int n)
{
    for (int i = 0; i < n; i++) {
        bits[i] = (Word16)random_range(1, 16);
        param[i] = (Word16)(next_random() & ((1 << bits[i]) - 1));
    }
}

static void case_lsf_msvq_ma_encprm(void)
{
    Encoder_State_fx *st = new_state();
    Word16 param[12], bits[12];
    Word16 no_indices = (Word16)random_range(0, 8);
    random_indices(param, bits, 12);
    Word16 core = (Word16)random_range(0, 3), acelp_mode = (Word16)random_range(0, 5), mid = (Word16)random_range(0, 1);
    put16("param", param, 12); put16("bits", bits, 12); put1("no_indices", no_indices); put1("core", core);
    put1("acelp_mode", acelp_mode); put1("mid_lpc", mid);
    Word16 nbits = lsf_msvq_ma_encprm(st, param, core, acelp_mode, mid, bits, no_indices);
    arrow(); put1("nbits", nbits); put_list(st); end_line();
    free(st);
}

static void case_lsf_bctcvq_encprm(void)
{
    Encoder_State_fx *st = new_state();
    Word16 param[12], bits[12];
    Word16 no_indices = (Word16)random_range(0, 10);
    random_indices(param, bits, 12);
    put16("param", param, 12); put16("bits", bits, 12); put1("no_indices", no_indices);
    Word16 nbits = lsf_bctcvq_encprm(st, param, bits, no_indices);
    arrow(); put1("nbits", nbits); put_list(st); end_line();
    free(st);
}

static void case_enc_lsf_tcxlpc(void)
{
    Encoder_State_fx *st = new_state();
    Word16 indices[5];
    indices[0] = (Word16)random_range(0, 1);
    indices[1] = (Word16)random_range(0, 31);
    indices[2] = (Word16)random_range(0, 15);
    indices[3] = (Word16)random_range(0, 15);
    indices[4] = (Word16)random_range(0, 3);
    Word16 *cursor = indices;
    put16("indices", indices, 5);
    Word16 nbits = enc_lsf_tcxlpc(&cursor, st);
    arrow(); put1("nbits", nbits); put1("consumed", cursor - indices); put_list(st); end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    const char *function = argv[2];
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(function, "lpc_quantization")) case_lpc_quantization();
        else if (!strcmp(function, "midlsf_enc")) case_midlsf_enc();
        else if (!strcmp(function, "lsf_msvq_ma_encprm")) case_lsf_msvq_ma_encprm();
        else if (!strcmp(function, "lsf_bctcvq_encprm")) case_lsf_bctcvq_encprm();
        else if (!strcmp(function, "enc_lsf_tcxlpc")) case_enc_lsf_tcxlpc();
        else { fprintf(stderr, "unknown function %s\n", function); return 2; }
    }
    return 0;
}
