/* Function-level oracle for lib_enc/enc_prm.c (enc_prm): the frame header, the LPC indices, the ACELP
 * payload and the TCX20 payload of the frames the Rust port writes (LPC-shaped arithmetic coder, no
 * IGF, no TNS, no harmonic-model index; the others it refuses by name).
 *
 * The state is built with calloc and every field enc_prm reads is set from the domain the encoder
 * produces: the rates and keys of acelp_sig_tbl for the signalling, the configuration indices
 * within their tables, the coded spectrum as single bits. After the call a byte comparison of the
 * state proves that nothing but the printed fields changed.
 *
 * `enc_prm_avq` runs the same frames with the algebraic LPC quantiser (lpcQuantization == 0): TCX20
 * frames whose LPC indices come from qlpc_avq.
 *
 *   corpus enc_prm COUNT SEED | enc_prm_avq COUNT SEED
 */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "cnst_fx.h"
#include "stat_enc_fx.h"

#define LIST_SLOTS 160
#define PRM_LEN 1400

extern const Word16 dico_lsf_abs_8b[];

static Indice_fx list_storage[MAX_NUM_INDICES];

static void put_list(const Encoder_State_fx *st)
{
    printf(" value=");
    for (int i = 0; i < LIST_SLOTS; i++) printf(i ? ",%u" : "%u", (unsigned)st->ind_list_fx[i].value);
    printf(" nb_bits=");
    for (int i = 0; i < LIST_SLOTS; i++) printf(i ? ",%d" : "%d", st->ind_list_fx[i].nb_bits);
    put1("next_ind", st->next_ind_fx);
    put1("last_ind", st->last_ind_fx);
    put1("nb_bits_tot", st->nb_bits_tot_fx);
}

static Word16 pick(const Word16 *x, int n) { return x[random_range(0, n - 1)]; }

/* A key of the acelp_sig_tbl section of `rate` with the channel-aware bit set. When `consistent`, the
 * sharpening bit must be the one a TCX coder type implies (coder types 2, 3 and 4 sharpen). */
static Word32 pick_rf_key(Word32 rate, int consistent)
{
    int at = 0;
    while (acelp_sig_tbl[at] != rate) at++;
    int first = at + 2, last = first;
    while (acelp_sig_tbl[last] < 7200 && last < 100) last++;
    Word32 keys[64];
    int n = 0;
    for (int i = first; i < last; i++) {
        Word32 key = acelp_sig_tbl[i];
        if (!((key >> 7) & 1)) continue;
        Word16 coder_type = (Word16)(key & 7), sharp = (Word16)((key >> 6) & 1);
        if (consistent && sharp != (coder_type == 2 || coder_type == 3 || coder_type == 4)) continue;
        keys[n++] = key;
    }
    return n ? keys[random_range(0, n - 1)] : -1;
}

static Word32 pick_key(Word32 rate, int only_ctype)
{
    int at = 0;
    while (acelp_sig_tbl[at] != rate) at++;
    int first = at + 2, last = first;
    while (acelp_sig_tbl[last] < 7200 && last < 100) last++;
    Word32 keys[64];
    int n = 0;
    for (int i = first; i < last; i++)
        if (only_ctype < 0 || (acelp_sig_tbl[i] & 7) == only_ctype) keys[n++] = acelp_sig_tbl[i];
    return n ? keys[random_range(0, n - 1)] : -1;
}

/* The LPC indices of a TCX20 frame as the algebraic quantiser writes them (a codebook-near LSF vector). */
static void fill_avq_indices(Word16 *index, Word32 sr_core)
{
    Word16 lsf[M], lsfmid[M], lsf_q[M], lsfmid_q[M], nb_indices = 0, nbbits[2];
    static const int noise_classes[] = {0, 3, 30, 300, 1500};
    int noise = noise_classes[random_range(0, 4)], entry = random_range(0, 255);
    for (int i = 0; i < M; i++) {
        int value = dico_lsf_abs_8b[entry * M + i] + (noise ? random_range(-noise, noise) : 0);
        int low = i ? lsf[i - 1] + 20 : 20;
        lsf[i] = (Word16)(value < low ? low : value);
        lsfmid[i] = lsf[i];
    }
    for (int i = M - 1; i >= 0; i--) {
        int high = 16300 - 20 * (M - 1 - i);
        if (lsf[i] > high) lsf[i] = (Word16)high;
    }
    memset(index, 0, NPRM_LPC_NEW * sizeof(Word16));
    qlpc_avq(lsf, lsfmid, lsf_q, lsfmid_q, index, &nb_indices, nbbits, TCX_20_CORE, sr_core);
}

static void put_inputs(const Encoder_State_fx *st, Word16 coder_type, const Word16 *param, const Word16 *param_lpc,
                       const Word16 *bits_param_lpc, Word16 no_param_lpc)
{
    put1("coder_type", coder_type); put1("nb_subfr", st->nb_subfr); put1("core", st->core_fx);
    put1("last_core", st->last_core_fx); put1("mdct_sw", st->mdct_sw); put1("mdct_sw_enable", st->mdct_sw_enable);
    put1("tcxonly", st->tcxonly); put1("clas", st->clas_fx); put1("rf_mode", st->rf_mode);
    put1("total_brate", st->total_brate_fx); put1("core_brate", st->core_brate_fx); put1("bwidth", st->bwidth_fx);
    put1("sharp", st->sharpFlag); put1("tcx_coder_type", st->tcx_cfg.coder_type);
    put1("lfac_next", st->tcx_cfg.lfacNext); put1("overlap_mode", st->tcx_cfg.tcx_curr_overlap_mode);
    put1("ctx_hm", st->tcx_cfg.ctx_hm); put1("glr", st->glr); put1("glr_idx", st->glr_idx[0]);
    put1("glr_reset", st->glr_reset); put1("last_coder_type_raw", st->last_coder_type_raw_fx);
    put1("enable_tcx_lpc", st->enableTcxLpc); put1("lpc_quantization", st->lpcQuantization);
    put1("sr_core", st->sr_core); put1("mid_lpc", st->acelp_cfg.midLpc); put1("bpf_mode", st->acelp_cfg.bpf_mode);
    put1("nrg_mode", st->acelp_cfg.nrg_mode); put1("ltp_mode", st->acelp_cfg.ltp_mode);
    put1("ltf_mode", st->acelp_cfg.ltf_mode); put16("gains_mode", st->acelp_cfg.gains_mode, 5);
    put16("cdk_index", st->acelp_cfg.fixed_cdk_index, 5); put1("bpf_gain_param", st->bpf_gain_param);
    put1("plc_waveadjust", st->enablePlcWaveadjust); put1("tonal_side_info", st->Tonal_SideInfo);
    put1("tcxltp", st->tcxltp); put1("shaped_ari", st->tcx_lpc_shaped_ari);
    put1("rf_target_bits_write", st->rf_target_bits_write); put1("bits_frame_core", st->bits_frame_core);
    put1("frame_size_index", st->frame_size_index);
    put16("param", param, PRM_LEN); put16("param_lpc", param_lpc, NPRM_LPC_NEW); put16("bits_param_lpc", bits_param_lpc, 12);
    put1("no_param_lpc", no_param_lpc);
}

static void case_enc_prm(int avq)
{
    static Encoder_State_fx state, before;
    static Word16 param[PRM_LEN], param_lpc[NPRM_LPC_NEW], bits_param_lpc[12];
    Encoder_State_fx *st = &state;
    memset(st, 0, sizeof(*st));
    memset(list_storage, 0, sizeof(list_storage));
    st->ind_list_fx = list_storage;
    reset_indices_enc_fx(st);

    int kind = random_range(0, 5); /* 0,1 ACELP, 2 TCX MODE1, 3 TCX MODE2, 4 TCX plain / rf, 5 TCX-only */
    int acelp = kind <= 1;
    Word16 coder_type = (Word16)random_range(0, 5);
    st->nb_subfr = (Word16)(random_range(0, 1) ? 4 : 5);
    st->core_fx = acelp ? ACELP_CORE : (random_range(0, 3) == 0 ? HQ_CORE : TCX_20_CORE);
    st->last_core_fx = (Word16)random_range(0, 3);
    st->clas_fx = (Word16)random_range(0, 7);
    st->bwidth_fx = (Word16)random_range(0, 3);
    st->tcx_cfg.coder_type = (Word16)random_range(0, 4);
    st->tcx_cfg.lfacNext = (Word16)random_range(-40, 40);
    {
        static const Word16 modes[] = {FULL_OVERLAP, MIN_OVERLAP, HALF_OVERLAP, ALDO_WINDOW};
        st->tcx_cfg.tcx_curr_overlap_mode = pick(modes, 4);
    }
    st->glr = (Word8)random_range(0, 1);
    st->glr_idx[0] = (Word16)random_range(0, 1);
    st->glr_reset = (Word8)random_range(0, 1);
    st->last_coder_type_raw_fx = (Word16)random_range(0, 5);
    st->sr_core = random_range(0, 1) ? 12800 : 16000;
    st->lpcQuantization = 1;
    st->enableTcxLpc = (Word8)(!acelp && random_range(0, 3) == 0);
    st->acelp_cfg.midLpc = (Word8)random_range(0, 1);
    st->acelp_cfg.bpf_mode = (Word16)random_range(0, 2);
    st->acelp_cfg.nrg_mode = (Word16)random_range(0, 2);
    st->acelp_cfg.ltp_mode = (Word16)random_range(0, 11);
    st->acelp_cfg.ltf_mode = (Word16)random_range(0, 2);
    for (int i = 0; i < 5; i++) {
        st->acelp_cfg.gains_mode[i] = (Word16)random_range(0, 9);
        st->acelp_cfg.fixed_cdk_index[i] = (Word16)random_range(0, ACELP_FIXED_CDK_NB - 1);
    }
    st->bpf_gain_param = (Word16)random_range(0, 3);
    st->enablePlcWaveadjust = (Word16)random_range(0, 1);
    st->Tonal_SideInfo = (Word16)random_range(0, 1);
    st->tcxltp = (Word8)random_range(0, 1);
    st->tcx_lpc_shaped_ari = 1;
    if (!acelp && random_range(0, 2) == 0) { static const Word32 srs[] = {25600, 32000, 48000}; st->sr_core = srs[random_range(0, 2)]; }
    st->tcx_cfg.ctx_hm = (Word8)random_range(0, 1);
    st->rf_target_bits_write = (Word16)random_range(0, 60);
    st->bits_frame_core = (Word16)random_range(300, 900);
    st->frame_size_index = (Word16)random_range(0, FRAME_SIZE_NB - 1);
    st->total_brate_fx = 13200;
    st->core_brate_fx = 13200;
    st->rf_mode = 0;
    st->mdct_sw = 0;
    st->mdct_sw_enable = 0;
    st->tcxonly = 0;

    if (kind == 2) { /* MODE1 TCX20 signalling */
        static const Word32 tcx_rates[] = {7200, 8000, 13200, 24400, 32000, 48000, 64000, 96000, 128000};
        Word32 rate = tcx_rates[random_range(0, 8)];
        st->core_fx = TCX_20_CORE;
        st->mdct_sw = MODE1;
        st->total_brate_fx = rate; st->core_brate_fx = rate;
        if (rate <= 16400) {
            Word32 key = pick_key(rate, LR_MDCT);
            if (key < 0) { case_enc_prm(avq); return; }
            st->bwidth_fx = (Word16)((key >> 3) & 7);
        }
    } else if (kind == 3) {
        st->core_fx = TCX_20_CORE;
        st->mdct_sw_enable = MODE2;
    } else if (kind == 4) {
        st->core_fx = TCX_20_CORE;
        if (random_range(0, 2) == 0) { /* channel-aware: the key must exist in the section of the rate */
            Word32 key = pick_rf_key(13200, 1);
            if (key < 0) { case_enc_prm(avq); return; }
            st->rf_mode = 1;
            st->tcx_cfg.coder_type = (Word16)(key & 7);
            st->bwidth_fx = (Word16)((key >> 3) & 7);
        }
    } else if (kind == 5) {
        st->core_fx = random_range(0, 1) ? TCX_20_CORE : HQ_CORE;
        st->tcxonly = 1;
    } else if (acelp && random_range(0, 3) == 0) {
        Word32 key = pick_rf_key(13200, 0);
        if (key < 0) { case_enc_prm(avq); return; }
        st->rf_mode = 1;
        coder_type = (Word16)(key & 7);
        st->bwidth_fx = (Word16)((key >> 3) & 7);
        st->sharpFlag = (Word16)((key >> 6) & 1);
    }
    if (acelp) { st->tcx_cfg.tcx_curr_overlap_mode = FULL_OVERLAP; st->bits_frame_core = 2400; }

    for (int i = 0; i < PRM_LEN; i++) param[i] = (Word16)(i < 8 ? random16() : (Word16)(next_random() & 1));
    if (!acelp) {
        /* The words past the TCX header: no harmonic-model index is written (the frames the Rust port
         * refuses carry one), so the flag after the LTP data is zero where it is read. */
        param[5] = (st->last_core_fx != ACELP_CORE && (st->tcx_cfg.ctx_hm || st->tcx_cfg.coder_type == VOICED ||
                                                       st->tcx_cfg.coder_type == GENERIC))
                       ? 0 : param[5];
        /* the LTP flag is a flag */
        param[2] = (Word16)random_range(0, 1);
    } else {
        for (int i = 0; i < 40; i++) param[i] = random16();
    }
    memset(param_lpc, 0, sizeof(param_lpc));
    for (int i = 0; i < 12; i++) {
        bits_param_lpc[i] = (Word16)random_range(1, 16);
        param_lpc[i] = (Word16)(next_random() & ((1 << bits_param_lpc[i]) - 1));
    }
    if (st->enableTcxLpc) param_lpc[0] = (Word16)random_range(0, 1);
    if (avq) {
        /* the algebraic quantiser: TCX20 frames without the TCX-only LPC */
        if (acelp || st->core_fx != TCX_20_CORE || st->enableTcxLpc) { case_enc_prm(avq); return; }
        st->lpcQuantization = 0;
        fill_avq_indices(param_lpc, st->sr_core);
    }
    Word16 no_param_lpc = (Word16)random_range(2, 8);
    Word16 L_frame = st->sr_core == 16000 ? 320 : 256;

    put_inputs(st, coder_type, param, param_lpc, bits_param_lpc, no_param_lpc);
    memcpy(&before, st, sizeof(before));
    enc_prm(coder_type, param, param_lpc, st, L_frame, NULL, bits_param_lpc, no_param_lpc);

    before.next_ind_fx = st->next_ind_fx;
    before.last_ind_fx = st->last_ind_fx;
    before.nb_bits_tot_fx = st->nb_bits_tot_fx;
    before.bits_frame_core = st->bits_frame_core;
    before.sharpFlag = st->sharpFlag;
    before.glr_idx[0] = st->glr_idx[0];
    before.glr_reset = st->glr_reset;
    if (memcmp(&before, st, sizeof(before)) != 0) {
        fprintf(stderr, "enc_prm changed a field the oracle does not list\n");
        exit(3);
    }
    arrow();
    put1("out_bits_frame_core", st->bits_frame_core); put1("out_sharp", st->sharpFlag);
    put1("out_glr_idx", st->glr_idx[0]); put1("out_glr_reset", st->glr_reset);
    put_list(st);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    const char *function = argv[2];
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(function, "enc_prm")) case_enc_prm(0);
        else if (!strcmp(function, "enc_prm_avq")) case_enc_prm(1);
        else { fprintf(stderr, "unknown function %s\n", function); return 2; }
    }
    return 0;
}
