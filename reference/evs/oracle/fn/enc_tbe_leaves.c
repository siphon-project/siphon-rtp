/* Function-level oracle for the functions of lib_enc/swb_tbe_enc_fx.c the captured calls of
 * `fn_enc_tbe_capture` do not reach on every branch (the conformance inputs never saturate the
 * original energy, never produce a zero gain, ...), lib_enc/tfa_enc.c (tfaCalcEnv_fx) and the LSP
 * search of lib_com/lsf_tools_fx.c (lpc2lsp_fx, root_search_fx, polynomial_eval_fx, calc_weight,
 * lsp_weights_fx). The static functions of swb_tbe_enc_fx.c are reached by including the file.
 *
 * Every case builds an Encoder_State_fx with calloc, sets the fields the function reads from the
 * domain the encoder produces, prints them, calls the reference and prints what it may change and
 * the list of indices it pushed. `corpus FUNCTION COUNT SEED` as for harness.h. */
#include <math.h>
#include "harness.h"
#include "../../c-code/lib_enc/swb_tbe_enc_fx.c"
#include "stat_enc_fx.h"

/* Not in a header of the reference. */
Word32 calc_weight(Word16 delta1, Word16 delta2, Word16 *n1);
Word32 polynomial_eval_fx(Word16 f, Word32 *coef, Word16 order);
Word16 root_search_fx(Word16 low, Word16 high, Word32 *v_low, Word32 *coef, Word16 order);

static Indice_fx list_storage[MAX_NUM_INDICES];

static Encoder_State_fx *new_state(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    memset(list_storage, 0, sizeof(list_storage));
    st->ind_list_fx = list_storage;
    reset_indices_enc_fx(st);
    return st;
}

/* The occupied slots of the list and its counters. */
static void put_list(const Encoder_State_fx *st)
{
    int first = 1;
    printf(" slot=");
    for (int i = 0; i < MAX_NUM_INDICES; i++) if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%d" : ",%d", i); first = 0; }
    first = 1;
    printf(" value=");
    for (int i = 0; i < MAX_NUM_INDICES; i++) if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%u" : ",%u", (unsigned)st->ind_list_fx[i].value); first = 0; }
    first = 1;
    printf(" bits=");
    for (int i = 0; i < MAX_NUM_INDICES; i++) if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%d" : ",%d", st->ind_list_fx[i].nb_bits); first = 0; }
    put1("next", st->next_ind_fx);
    put1("last", st->last_ind_fx);
    put1("total", st->nb_bits_tot_fx);
}

static Word16 pick(const Word16 *x, int n) { return x[random_range(0, n - 1)]; }

/* A positive Word32 of a random magnitude. */
static Word32 positive_magnitude(int max_bits)
{
    Word32 v = (Word32)(next_random() & 0x7fffffff);
    return v >> random_range(31 - max_bits, 30);
}

static void case_closest_centroid(void)
{
    Word16 data[10], weights[10], quantizer[160];
    Word16 length = (Word16)random_range(1, 10), centroids = (Word16)random_range(1, 16);
    random_signal(data, 10, 16000);
    for (int i = 0; i < 10; i++) weights[i] = (Word16)random_range(1, 32767);
    for (int i = 0; i < 160; i++) quantizer[i] = (next_random() % 5) ? (Word16)random_range(-16000, 16000) : random16();
    put16("data", data, length); put16("weights", weights, length); put16("quantizer", quantizer, centroids * length);
    put1("centroids", centroids); put1("length", length);
    Word16 idx = closest_centroid_fx(data, weights, quantizer, centroids, length);
    arrow(); put1("idx", idx); end_line();
}

static void case_closest_centroid_lc(void)
{
    Word16 data[4], quantizer[128];
    Word16 centroids = (Word16)random_range(1, 32);
    random_signal(data, 4, 20000);
    for (int i = 0; i < 128; i++) quantizer[i] = (next_random() % 5) ? (Word16)random_range(-20000, 20000) : random16();
    put16("data", data, 4); put16("quantizer", quantizer, centroids * 4); put1("centroids", centroids);
    Word16 idx = closest_centroid_lc_fx(data, quantizer, centroids);
    arrow(); put1("idx", idx); end_line();
}

static void case_determine_gain_weights(void)
{
    Word32 gain[4];
    Word16 weights[4] = {0, 0, 0, 0}, dims = (Word16)random_range(1, 4);
    for (int i = 0; i < 4; i++) gain[i] = next_random() % 6 == 0 ? (Word32)random_range(0, 20) : positive_magnitude(30);
    put32("gain", gain, dims); put1("dims", dims);
    determine_gain_weights_fx(gain, weights, dims);
    arrow(); put16("weights", weights, dims); end_line();
}

static void sorted_codebook(Word32 *cb, int n)
{
    Word32 v = (Word32)random_range(0, 5000);
    for (int i = 0; i < n; i++) { v += (Word32)random_range(1, 200000); cb[i] = v; }
}

static void case_return_m_least(void)
{
    Word32 codebook[64], inp;
    Word16 least[4] = {-1, -1, -1, -1};
    Word16 num_grp = (Word16)(next_random() & 1 ? 16 : 64);
    sorted_codebook(codebook, num_grp);
    inp = next_random() % 4 ? (Word32)random_range(0, 14000000) : positive_magnitude(30);
    put32("inp", &inp, 1); put32("codebook", codebook, num_grp); put1("num_grp", num_grp);
    return_M_Least_fx_GainFrame(&inp, codebook, num_grp, 4, least);
    arrow(); put16("least", least, 4); end_line();
}

static void case_singlevectortest_gain(void)
{
    Word32 codebook[64], inp, recon = 0x5a5a5a5a;
    Word16 index = -1, num_grp = (Word16)(next_random() & 1 ? 16 : 64);
    sorted_codebook(codebook, num_grp);
    inp = next_random() % 4 ? (Word32)random_range(0, 14000000) : positive_magnitude(30);
    put32("inp", &inp, 1); put32("codebook", codebook, num_grp); put1("num_grp", num_grp);
    singlevectortest_gain_fx(&inp, 1, num_grp, &index, &recon, codebook);
    arrow(); put1("index", index); put32("recon", &recon, 1); end_line();
}

static void case_quantize_subgains(void)
{
    static const Word16 extls[] = {WB_TBE, SWB_TBE, FB_TBE};
    Encoder_State_fx *st = new_state();
    Word16 subgains[NUM_SHB_SUBFR], extl = pick(extls, 3);
    for (int i = 0; i < NUM_SHB_SUBFR; i++) subgains[i] = 0x5a5a;
    for (int i = 0; i < 4; i++) subgains[i] = next_random() % 7 == 0 ? 0 : (next_random() & 1 ? (Word16)random_range(3277, 32767) : (Word16)random_range(1, 32767));
    st->codec_mode = (Word16)random_range(1, 2);
    put1("codec_mode", st->codec_mode); put1("extl", extl); put16("subgains", subgains, 4);
    QuantizeSHBsubgains_fx(st, subgains, extl);
    arrow(); put16("subgains", subgains, NUM_SHB_SUBFR); put1("idx", st->idxSubGains_fx); put_list(st); end_line();
    free(st);
}

static void case_quantize_framegain(void)
{
    static const Word16 extls[] = {WB_TBE, SWB_TBE, FB_TBE};
    static const Word32 brates[] = {350, 1050, 0};
    Encoder_State_fx *st = new_state();
    Word16 extl = pick(extls, 3), rf_ind = 0x5a5a;
    Word32 extl_brate = extl == WB_TBE ? brates[random_range(0, 1)] : 0;
    Word32 gain = next_random() % 8 == 0 ? (Word32)random_range(0, 12) : (next_random() % 3 ? positive_magnitude(24) : positive_magnitude(31));
    st->codec_mode = (Word16)random_range(1, 2);
    st->rf_mode = (Word16)(next_random() % 3 == 0);
    st->rf_frame_type = (Word16)random_range(0, 8);
    put1("codec_mode", st->codec_mode); put1("rf_mode", st->rf_mode); put1("rf_frame_type", st->rf_frame_type);
    put1("extl", extl); put1("extl_brate", extl_brate); put32("gain", &gain, 1);
    QuantizeSHBframegain_fx(st, &gain, extl, extl_brate, &rf_ind);
    arrow(); put32("gain", &gain, 1); put1("rf_ind", rf_ind); put1("g_frame_wb", st->gFrame_WB_fx);
    put1("idx_frame_gain", st->idxFrameGain_fx); put_list(st); end_line();
    free(st);
}

static void case_quant_ener_sf(void)
{
    Encoder_State_fx *st = new_state();
    Word32 ener = next_random() % 5 ? positive_magnitude(30) + 1 : 1;
    Word16 q_ener = (Word16)random_range(0, 3);
    st->codec_mode = (Word16)random_range(1, 2);
    put1("codec_mode", st->codec_mode); put32("ener", &ener, 1); put1("q_ener", q_ener);
    Quant_shb_ener_sf_fx(st, &ener, q_ener);
    arrow(); put32("ener", &ener, 1); put1("idx", st->idx_shb_fr_gain_fx); put_list(st); end_line();
    free(st);
}

static void case_quant_res_gshape(void)
{
    Encoder_State_fx *st = new_state();
    Word16 shapes[NB_SUBFR16k];
    for (int i = 0; i < NB_SUBFR16k; i++) shapes[i] = next_random() % 8 == 0 ? (Word16)random_range(0, 3000) : (Word16)random_range(0, 32767);
    st->codec_mode = (Word16)random_range(1, 2);
    put1("codec_mode", st->codec_mode); put16("shapes", shapes, NB_SUBFR16k);
    Quant_shb_res_gshape_fx(st, shapes);
    arrow(); put16("shapes", shapes, NB_SUBFR16k); put16("idx", st->idx_res_gs_fx, NB_SUBFR16k); put_list(st); end_line();
    free(st);
}

static void case_quant_bwe_lsf(void)
{
    Encoder_State_fx *st = new_state();
    Word16 lsf[LPC_SHB_ORDER], q[LPC_SHB_ORDER];
    int v = random_range(0, 800);
    for (int i = 0; i < LPC_SHB_ORDER; i++) { v += random_range(100, next_random() & 1 ? 1500 : 3000); lsf[i] = (Word16)(v > 16300 ? 16300 : v); }
    st->codec_mode = (Word16)random_range(1, 2);
    put1("codec_mode", st->codec_mode); put16("lsf", lsf, LPC_SHB_ORDER);
    Quant_BWE_LSF_fx(st, lsf, q);
    arrow(); put16("q", q, LPC_SHB_ORDER); put16("lsf_idx", st->lsf_idx_fx, NUM_Q_LSF); put1("m_idx", st->m_idx_fx);
    put1("grid_idx", st->grid_idx_fx); put_list(st); end_line();
    free(st);
}

static void random_signal_mix(Word16 *x, int n)
{
    int kind = random_range(0, 5);
    if (kind == 0) random_signal(x, n, 32767);
    else if (kind == 1) for (int i = 0; i < n; i++) x[i] = random16();
    else if (kind == 2) random_signal(x, n, 4000);
    else if (kind == 3) random_signal(x, n, 300);
    else if (kind == 4) for (int i = 0; i < n; i++) x[i] = (Word16)(next_random() & 1 ? 32767 : -32768);
    else {
        /* blocks of 20 samples at different levels, so that only some of the gains saturate */
        static const int levels[] = {32767, 32767, 8000, 300, 0};
        for (int i = 0; i < n; i += 20) {
            int level = levels[random_range(0, 4)];
            for (int j = i; j < i + 20 && j < n; j++) x[j] = level == 0 ? 0 : (Word16)random_range(-level, level);
        }
    }
}

static void case_estimate_gain_shape(void)
{
    Word16 ori[400], syn[400], subgain[NUM_SHB_SUBFR], q_ori = (Word16)random_range(-2, 12), q_syn = (Word16)random_range(-2, 12);
    Word16 sat = 0, wb = (Word16)(next_random() % 3 == 0);
    for (int i = 0; i < NUM_SHB_SUBFR; i++) subgain[i] = 0x5a5a;
    random_signal_mix(ori, 400); random_signal_mix(syn, 400);
    if (next_random() % 3 == 0) for (int i = 0; i < 400; i++) syn[i] = (Word16)(syn[i] / 8);
    put1("wb", wb); put16("ori", ori, 400); put16("syn", syn, 400); put1("q_ori", q_ori); put1("q_syn", q_syn);
    if (wb) EstimateSHBGainShape_fx(SHB_OVERLAP_LEN / 2, ori, q_ori, syn, q_syn, subgain, subwin_wb_fx, NULL);
    else EstimateSHBGainShape_fx(SHB_OVERLAP_LEN, ori, q_ori, syn, q_syn, subgain, subwin_shb_fx, &sat);
    arrow(); put16("subgain", subgain, wb ? 4 : 4); put1("sat", sat); end_line();
}

static void case_estimate_frame_gain(void)
{
    Word16 ori[400], syn[400], subgain[NUM_SHB_SUBFR], q_ori = (Word16)random_range(-2, 12), q_syn = (Word16)random_range(-2, 12);
    Word16 wb = (Word16)(next_random() % 3 == 0), sat = (Word16)random_range(0, 4);
    Word32 gain = 0x5a5a5a5a;
    random_signal_mix(ori, 400); random_signal_mix(syn, 400);
    if (next_random() % 3 == 0) for (int i = 0; i < 400; i++) syn[i] = (Word16)(syn[i] / 8);
    for (int i = 0; i < NUM_SHB_SUBFR; i++) subgain[i] = (Word16)random_range(1, 32767);
    put1("wb", wb); put16("ori", ori, 400); put16("syn", syn, 400); put1("q_ori", q_ori); put1("q_syn", q_syn);
    put16("subgain", subgain, NUM_SHB_SUBFR); put1("sat", sat);
    if (wb) EstimateSHBFrameGain_fx(SHB_OVERLAP_LEN / 2, ori, q_ori, syn, q_syn, subgain, &gain, window_wb_fx, subwin_wb_fx, 0);
    else EstimateSHBFrameGain_fx(SHB_OVERLAP_LEN, ori, q_ori, syn, q_syn, subgain, &gain, window_shb_fx, subwin_shb_fx, sat);
    arrow(); put32("gain", &gain, 1); end_line();
}

static void case_pow_off_pk(void)
{
    Word16 a[NUM_SHB_SUBFR];
    static const Word16 lens[] = {4, 8, 16}, steps[] = {1, 2, 4};
    int k = random_range(0, 2);
    Word16 len = lens[k], step = steps[k];
    for (int i = 0; i < NUM_SHB_SUBFR; i++) a[i] = (Word16)random_range(0, 32767);
    put16("a", a, NUM_SHB_SUBFR); put1("len", len); put1("step", step);
    Word32 r = pow_off_pk_fx(a, len, step);
    arrow(); put32("r", &r, 1); end_line();
}

static void fill_tbe_memories(Encoder_State_fx *st)
{
    int magnitude = next_random() % 4 == 0 ? 32767 : (next_random() & 1 ? 3000 : 100);
    random_signal(st->old_bwe_exc_extended_fx, 12, magnitude);
    random_signal(st->mem_genSHBexc_filt_down_shb_fx, 7, magnitude);
    random_signal(st->mem_genSHBexc_filt_down_wb2_fx, 7, magnitude);
    random_signal(st->mem_genSHBexc_filt_down_wb3_fx, 7, magnitude);
    random_signal(st->state_lpc_syn_fx, 10, magnitude);
    random_signal(st->state_syn_shbexc_fx, 20, magnitude);
    random_signal(st->mem_stp_swb_fx, 10, magnitude);
    random_signal(st->fb_state_lpc_syn_fx, 10, magnitude);
    st->tbe_demph_fx = (Word16)random_range(-magnitude, magnitude);
    st->tbe_premph_fx = (Word16)random_range(-magnitude, magnitude);
    st->fb_tbe_demph_fx = (Word16)random_range(-magnitude, magnitude);
    st->mem_csfilt_fx[0] = next_random() % 3 ? (Word32)random_range(-100000, 100000) << random_range(0, 14) : 0;
    st->mem_csfilt_fx[1] = next_random() % 3 ? (Word32)random_range(-100000, 100000) << random_range(0, 14) : 0;
    st->total_brate_fx = (Word32)(next_random() & 1 ? 13200 : 24400);
    st->extl_fx = pick((const Word16[]){WB_TBE, SWB_TBE, FB_TBE}, 3);
}

static void put_tbe_memories(const Encoder_State_fx *st)
{
    put16("old_bwe_exc_extended", st->old_bwe_exc_extended_fx, 12);
    put16("down_shb", st->mem_genSHBexc_filt_down_shb_fx, 7);
    put16("down_wb2", st->mem_genSHBexc_filt_down_wb2_fx, 7);
    put16("down_wb3", st->mem_genSHBexc_filt_down_wb3_fx, 7);
    put16("state_lpc_syn", st->state_lpc_syn_fx, 10);
    put16("state_syn_shbexc", st->state_syn_shbexc_fx, 20);
    put16("mem_stp_swb", st->mem_stp_swb_fx, 10);
    put16("fb_state_lpc_syn", st->fb_state_lpc_syn_fx, 10);
    put1("tbe_demph", st->tbe_demph_fx); put1("tbe_premph", st->tbe_premph_fx); put1("fb_tbe_demph", st->fb_tbe_demph_fx);
    put32("mem_csfilt", st->mem_csfilt_fx, 2);
    put1("total_brate", st->total_brate_fx); put1("extl", st->extl_fx);
}

static void case_find_max_mem(void)
{
    Encoder_State_fx *st = new_state();
    Word16 n_mem = 0x5a5a, n_mem2 = 0x5a5a;
    int wb = next_random() % 3 == 0;
    fill_tbe_memories(st);
    put1("wb", wb); put_tbe_memories(st);
    if (wb) find_max_mem_wb_enc(st, &n_mem); else find_max_mem_enc(st, &n_mem, &n_mem2);
    arrow(); put1("n_mem", n_mem); put1("n_mem2", wb ? 0 : n_mem2); end_line();
    free(st);
}

static void case_rescale_mem(void)
{
    Encoder_State_fx *st = new_state();
    int wb = next_random() % 3 == 0;
    Word16 sf = (Word16)random_range(-4, 5);
    fill_tbe_memories(st);
    for (int i = 0; i < 12; i++) st->old_bwe_exc_extended_fx[i] = (Word16)(st->old_bwe_exc_extended_fx[i] >> 4);
    put1("wb", wb); put1("sf", sf); put_tbe_memories(st);
    if (wb) rescale_genWB_mem_enc(st, sf); else rescale_genSHB_mem_enc(st, sf);
    arrow(); put_tbe_memories(st); end_line();
    free(st);
}

static void case_gain_fr_smooth(void)
{
    Encoder_State_fx *st = new_state();
    Word16 frame[LPC_SHB_ORDER + L_FRAME16k + L_SHB_LAHEAD + 4], lpc[LPC_SHB_ORDER + 1], lsp[LPC_SHB_ORDER];
    Word16 ma = 0x5a5a, attenuate = 0x5a5a, smooth = 0x5a5a;
    int v = random_range(0, 2000), tight = next_random() % 2;
    for (int i = 0; i < LPC_SHB_ORDER; i++) {
        v += (tight && i == 4) ? random_range(0, 400) : random_range(500, 2500);
        lsp[i] = (Word16)(v > 32000 ? 32000 : v);
    }
    lpc[0] = 4096;
    for (int i = 1; i <= LPC_SHB_ORDER; i++) lpc[i] = (Word16)random_range(-3000, 3000);
    random_signal_mix(frame, L_FRAME16k + L_SHB_LAHEAD);
    random_signal(st->lsp_shb_slow_interpl_fx, LPC_SHB_ORDER, 32000);
    random_signal(st->lsp_shb_fast_interpl_fx, LPC_SHB_ORDER, 32000);
    int near = next_random() % 3 == 0;
    for (int i = 0; i < LPC_SHB_ORDER; i++) {
        if (near) { st->lsp_shb_slow_interpl_fx[i] = (Word16)(lsp[i] + random_range(-20, 20)); st->lsp_shb_fast_interpl_fx[i] = (Word16)(lsp[i] + random_range(-20, 20)); }
        st->lsp_shb_slow_interpl_fx[i] = (Word16)abs(st->lsp_shb_slow_interpl_fx[i]);
        st->lsp_shb_fast_interpl_fx[i] = (Word16)abs(st->lsp_shb_fast_interpl_fx[i]);
    }
    for (int i = 0; i < 3; i++) st->lsp_shb_spacing_fx[i] = (Word16)random_range(0, 600);
    random_signal(st->shb_inv_filt_mem_fx, LPC_SHB_ORDER, 3000);
    st->last_extl_fx = pick((const Word16[]){WB_TBE, SWB_TBE, FB_TBE, SWB_BWE, -1}, 5);
    st->prev_frGainAtten_fx = (Word16)random_range(0, 1);
    st->total_brate_fx = (Word32)pick((const Word16[]){13200 / 4, 0}, 1) * 0 + (next_random() % 3 ? 13200 : 24400);
    put1("last_extl", st->last_extl_fx); put1("prev_atten", st->prev_frGainAtten_fx); put1("total_brate", st->total_brate_fx);
    put16("slow", st->lsp_shb_slow_interpl_fx, LPC_SHB_ORDER); put16("fast", st->lsp_shb_fast_interpl_fx, LPC_SHB_ORDER);
    put16("spacing", st->lsp_shb_spacing_fx, 3); put16("inv_mem", st->shb_inv_filt_mem_fx, LPC_SHB_ORDER);
    put16("frame", frame, L_FRAME16k + L_SHB_LAHEAD); put16("lpc", lpc, LPC_SHB_ORDER + 1); put16("lsp", lsp, LPC_SHB_ORDER);
    gainFrSmooth_En_fx(st, frame, lpc, lsp, &ma, &attenuate, &smooth);
    arrow(); put16("frame", frame, L_FRAME16k + L_SHB_LAHEAD); put1("ma", ma); put1("attenuate", attenuate); put1("smooth", smooth);
    put16("slow", st->lsp_shb_slow_interpl_fx, LPC_SHB_ORDER); put16("fast", st->lsp_shb_fast_interpl_fx, LPC_SHB_ORDER);
    put16("spacing", st->lsp_shb_spacing_fx, 3); put16("inv_mem", st->shb_inv_filt_mem_fx, LPC_SHB_ORDER);
    put1("prev_atten", st->prev_frGainAtten_fx); end_line();
    free(st);
}

static void case_write_bitstream(void)
{
    Encoder_State_fx *st = new_state();
    static const Word32 rates[] = {9600, 13200, 16400, 24400, 32000};
    st->total_brate_fx = rates[random_range(0, 4)];
    st->rf_mode = (Word16)(next_random() % 4 == 0);
    st->bwidth_fx = (Word16)random_range(1, 3);
    st->lsf_WB_fx = (Word16)random_range(0, 3); st->gFrame_WB_fx = (Word16)random_range(0, 15);
    for (int i = 0; i < NUM_Q_LSF; i++) st->lsf_idx_fx[i] = (Word16)random_range(0, 255);
    st->m_idx_fx = (Word16)random_range(0, 3); st->grid_idx_fx = (Word16)random_range(0, 3);
    st->idxSubGains_fx = (Word16)random_range(0, 31); st->idxFrameGain_fx = (Word16)random_range(0, 31);
    st->idx_shb_fr_gain_fx = (Word16)random_range(0, 63);
    for (int i = 0; i < NB_SUBFR16k; i++) st->idx_res_gs_fx[i] = (Word16)random_range(0, 7);
    st->idx_mixFac_fx = (Word16)random_range(0, 7); st->tec_tfa = (Word16)random_range(0, 1);
    st->tec_flag = (Word16)random_range(0, 1); st->tfa_flag = (Word16)random_range(0, 1);
    st->idxGain_fx = (Word16)random_range(0, 15);
    put1("total_brate", st->total_brate_fx); put1("rf_mode", st->rf_mode); put1("bwidth", st->bwidth_fx);
    put1("lsf_wb", st->lsf_WB_fx); put1("g_frame_wb", st->gFrame_WB_fx); put16("lsf_idx", st->lsf_idx_fx, NUM_Q_LSF);
    put1("m_idx", st->m_idx_fx); put1("grid_idx", st->grid_idx_fx); put1("sub_gains", st->idxSubGains_fx);
    put1("frame_gain", st->idxFrameGain_fx); put1("shb_fr_gain", st->idx_shb_fr_gain_fx); put16("res_gs", st->idx_res_gs_fx, NB_SUBFR16k);
    put1("mix_fac", st->idx_mixFac_fx); put1("tec_tfa", st->tec_tfa); put1("tec_flag", st->tec_flag);
    put1("tfa_flag", st->tfa_flag); put1("idx_gain", st->idxGain_fx);
    tbe_write_bitstream_fx(st);
    arrow(); put_list(st); end_line();
    free(st);
}

static void case_tfa_calc_env(void)
{
    Word16 speech[L_FRAME16k];
    Word32 enr[N_TEC_TFA_SUBFR];
    random_signal_mix(speech, L_FRAME16k);
    for (int i = 0; i < N_TEC_TFA_SUBFR; i++) enr[i] = 0x5a5a5a5a;
    put16("speech", speech, L_FRAME16k);
    tfaCalcEnv_fx(speech, enr);
    arrow(); put32("enr", enr, N_TEC_TFA_SUBFR); end_line();
}

/* A random LPC of the given order: stable (reflection coefficients below 0.97) most of the time,
 * random otherwise; Q27 and negated, as swb_tbe_enc_fx / wb_tbe_enc_fx pass it. */
static void random_lpc_q27(Word32 *a, int order, int stable)
{
    double lpc[16] = {0}, next[16];
    if (stable) {
        for (int i = 1; i <= order; i++) {
            double k = ((double)random_range(-970, 970)) / 1000.0;
            if (next_random() % 3 == 0) k = ((double)random_range(-400, 400)) / 1000.0;
            for (int j = 1; j < i; j++) next[j] = lpc[j] + k * lpc[i - j];
            for (int j = 1; j < i; j++) lpc[j] = next[j];
            lpc[i] = k;
        }
        for (int i = 0; i < order; i++) a[i] = (Word32)(-lpc[i + 1] * 134217728.0);
    } else {
        for (int i = 0; i < order; i++) a[i] = (Word32)random_range(-300000000, 300000000);
    }
}

static void case_lpc2lsp(void)
{
    Word32 a[11];
    Word16 freq[10], old[10], order = (Word16)pick((const Word16[]){4, 6, 10}, 3);
    for (int i = 0; i < 10; i++) { old[i] = (Word16)(1000 + 1500 * i); freq[i] = 0x5a5a; }
    random_lpc_q27(a, order, next_random() % 6 != 0);
    put32("a", a, order); put16("old", old, order); put1("order", order);
    Word16 flag = lpc2lsp_fx(a, freq, old, order);
    arrow(); put1("flag", flag); put16("freq", freq, order); end_line();
}

static void case_lsp_weights(void)
{
    Word16 lsp[10], w[10], order = (Word16)pick((const Word16[]){4, 6, 10}, 3), q_out = 0x5a5a;
    int v = random_range(0, 1500);
    for (int i = 0; i < 10; i++) w[i] = 0;
    for (int i = 0; i < order; i++) { v += random_range(200, 16000 / order); lsp[i] = (Word16)(v > 16300 ? 16300 : v); }
    put16("lsp", lsp, order); put1("order", order);
    lsp_weights_fx(lsp, w, order, &q_out);
    arrow(); put16("w", w, order); put1("q_out", q_out); end_line();
}

static void case_calc_weight(void)
{
    Word16 d1 = (Word16)random_range(1, 16000), d2 = (Word16)random_range(1, 16000), n1 = 0x5a5a;
    put1("d1", d1); put1("d2", d2);
    Word32 r = calc_weight(d1, d2, &n1);
    arrow(); put32("r", &r, 1); put1("n1", n1); end_line();
}

static void case_polynomial_eval(void)
{
    Word32 coef[6];
    Word16 order = (Word16)pick((const Word16[]){4, 6, 10}, 3), f = (Word16)random_range(0, 255);
    for (int i = 0; i <= order / 2; i++) coef[i] = random32() >> random_range(0, 6);
    put32("coef", coef, order / 2 + 1); put1("order", order); put1("f", f);
    Word32 r = polynomial_eval_fx(f, coef, order);
    arrow(); put32("r", &r, 1); end_line();
}

static void case_root_search(void)
{
    Word32 coef[6], v_low;
    Word16 order = (Word16)pick((const Word16[]){4, 6, 10}, 3), low = (Word16)random_range(0, 200), high;
    for (int i = 0; i <= order / 2; i++) coef[i] = random32() >> random_range(0, 6);
    high = (Word16)(low + random_range(1, 30));
    v_low = polynomial_eval_fx(low, coef, order);
    if (next_random() % 5 == 0) v_low = -v_low;
    put32("coef", coef, order / 2 + 1); put1("order", order); put1("low", low); put1("high", high); put32("v_low", &v_low, 1);
    Word16 r = root_search_fx(low, high, &v_low, coef, order);
    arrow(); put1("r", r); put32("v_low", &v_low, 1); end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        const char *f = argv[2];
        if (!strcmp(f, "closest_centroid")) case_closest_centroid();
        else if (!strcmp(f, "closest_centroid_lc")) case_closest_centroid_lc();
        else if (!strcmp(f, "determine_gain_weights")) case_determine_gain_weights();
        else if (!strcmp(f, "return_m_least")) case_return_m_least();
        else if (!strcmp(f, "singlevectortest_gain")) case_singlevectortest_gain();
        else if (!strcmp(f, "quantize_subgains")) case_quantize_subgains();
        else if (!strcmp(f, "quantize_framegain")) case_quantize_framegain();
        else if (!strcmp(f, "quant_ener_sf")) case_quant_ener_sf();
        else if (!strcmp(f, "quant_res_gshape")) case_quant_res_gshape();
        else if (!strcmp(f, "quant_bwe_lsf")) case_quant_bwe_lsf();
        else if (!strcmp(f, "estimate_gain_shape")) case_estimate_gain_shape();
        else if (!strcmp(f, "estimate_frame_gain")) case_estimate_frame_gain();
        else if (!strcmp(f, "pow_off_pk")) case_pow_off_pk();
        else if (!strcmp(f, "find_max_mem")) case_find_max_mem();
        else if (!strcmp(f, "rescale_mem")) case_rescale_mem();
        else if (!strcmp(f, "gain_fr_smooth")) case_gain_fr_smooth();
        else if (!strcmp(f, "write_bitstream")) case_write_bitstream();
        else if (!strcmp(f, "tfa_calc_env")) case_tfa_calc_env();
        else if (!strcmp(f, "lpc2lsp")) case_lpc2lsp();
        else if (!strcmp(f, "lsp_weights")) case_lsp_weights();
        else if (!strcmp(f, "calc_weight")) case_calc_weight();
        else if (!strcmp(f, "polynomial_eval")) case_polynomial_eval();
        else if (!strcmp(f, "root_search")) case_root_search();
        else { fprintf(stderr, "unknown function %s\n", f); return 2; }
    }
    return 0;
}
