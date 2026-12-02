/* Function-level oracle for lib_enc/decision_matrix_enc_fx.c (decision_matrix_enc_fx, signalling_enc_fx,
 * signalling_enc_rf, signalling_mode1_tcx20_enc), lib_enc/enc_prm.c (enc_prm_rf) and
 * lib_enc/swb_bwe_enc_fx.c (wb_bwe_enc_fx).
 *
 * Every case builds an Encoder_State_fx with calloc, sets the fields the function reads from the
 * domain the encoder produces (rates from the bit rate table, signalling keys from the section of
 * acelp_sig_tbl of the rate), prints them, calls the reference and prints the fields it may change
 * and the list of indices it pushed. */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "cnst_fx.h"
#include "stat_enc_fx.h"

#define LIST_SLOTS 48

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
    put1("next_ind", st->next_ind_fx);
    put1("last_ind", st->last_ind_fx);
    put1("nb_bits_tot", st->nb_bits_tot_fx);
}

static const Word32 rates[] = {7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000};

static Word32 pick_rate(void) { return rates[random_range(0, 10)]; }
/* The rates acelp_sig_tbl holds a section for (MODE1 ACELP signalling); the reference scans off the
 * table for any other rate. */
static Word32 pick_table_rate(void)
{
    static const Word32 table_rates[] = {7200, 8000, 13200, 32000, 64000};
    return table_rates[random_range(0, 4)];
}
static Word16 pick(const Word16 *x, int n) { return x[random_range(0, n - 1)]; }

static void case_decision_matrix(void)
{
    static const Word16 cores[] = {0, 1, 3, 4}, coder_types[] = {0, 1, 2, 3, 4, 5};
    static const Word32 fs[] = {8000, 16000, 32000, 48000};
    Encoder_State_fx *st = new_state();
    Word16 sp1 = (Word16)random_range(0, 1), sp2 = (Word16)random_range(0, 1);
    Word16 coder_type = pick(coder_types, 6), vad_flag = (Word16)random_range(0, 1), hq_core_type = 77;
    st->Opt_DTX_ON_fx = (Word16)random_range(0, 1);
    st->core_brate_fx = (next_random() & 3) == 0 ? (Word32)(next_random() & 1 ? 2400 : 0) : pick_rate();
    st->input_Fs_fx = fs[random_range(0, 3)];
    st->bwidth_fx = (Word16)random_range(0, 3);
    st->Opt_SC_VBR_fx = (Word16)((next_random() % 6) == 0);
    st->ppp_mode_fx = (Word16)random_range(0, 1);
    st->nelp_mode_fx = (Word16)random_range(0, 1);
    st->last_bwidth_fx = (Word16)random_range(0, 3);
    st->last_Opt_SC_VBR_fx = (Word16)random_range(0, 1);
    st->last_core_fx = pick(cores, 4);
    st->GSC_noisy_speech_fx = (Word16)random_range(0, 1);
    st->ini_frame_fx = (Word16)random_range(0, 1);
    st->rf_mode = (Word16)random_range(0, 1);
    st->total_brate_fx = pick_rate();
    put1("opt_dtx_on", st->Opt_DTX_ON_fx); put1("core_brate", st->core_brate_fx);
    put1("input_fs", st->input_Fs_fx); put1("bwidth", st->bwidth_fx); put1("opt_sc_vbr", st->Opt_SC_VBR_fx);
    put1("ppp_mode", st->ppp_mode_fx); put1("nelp_mode", st->nelp_mode_fx);
    put1("last_bwidth", st->last_bwidth_fx); put1("last_opt_sc_vbr", st->last_Opt_SC_VBR_fx);
    put1("last_core", st->last_core_fx); put1("gsc_noisy", st->GSC_noisy_speech_fx);
    put1("ini_frame", st->ini_frame_fx); put1("rf_mode", st->rf_mode); put1("total_brate", st->total_brate_fx);
    put1("sp1", sp1); put1("sp2", sp2); put1("coder_type", coder_type); put1("vad_flag", vad_flag);
    decision_matrix_enc_fx(st, sp1, sp2, coder_type, vad_flag, &hq_core_type);
    arrow();
    put1("core", st->core_fx); put1("extl", st->extl_fx); put1("extl_brate", st->extl_brate_fx);
    put1("igf", st->igf); put1("core_brate", st->core_brate_fx); put1("total_brate", st->total_brate_fx);
    put1("nelp_mode", st->nelp_mode_fx); put1("rf_mode", st->rf_mode); put1("last_core", st->last_core_fx);
    put1("last_core_brate", st->last_core_brate_fx); put1("last_extl", st->last_extl_fx);
    put1("hq_core_type", hq_core_type);
    end_line();
    free(st);
}

/* A key of the acelp_sig_tbl section of `rate`, optionally restricted to coder type `only_ctype`
 * (-1 for any); returns -1 when the section has none. */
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

static void case_signalling(void)
{
    static const Word16 cores[] = {0, 1, 3, 4};
    Encoder_State_fx *st = new_state();
    Word32 key = -1;
    Word16 sharp = 0;
    int mode2 = (next_random() % 8) == 0;
    Word32 rate = mode2 ? pick_rate() : pick_table_rate();
    Word16 acelp = (Word16)random_range(0, 3) != 0;
    st->mdct_sw = mode2 ? MODE2 : MODE1;
    st->total_brate_fx = rate;
    st->core_brate_fx = (next_random() % 8) == 0 ? (Word32)(next_random() & 1 ? 2400 : 0) : rate;
    st->bwidth_fx = (Word16)random_range(0, 3);
    st->core_fx = acelp ? ACELP_CORE : HQ_CORE;
    if (mode2) st->core_fx = HQ_CORE;
    st->ppp_mode_fx = (next_random() % 10) == 0;
    st->nelp_mode_fx = (next_random() % 10) == 0;
    st->extl_fx = (Word16)random_range(-1, 8);
    st->extl_brate_fx = (next_random() & 1) ? (Word32)random_range(0, 3000) : 0;
    st->last_core_fx = pick(cores, 4);
    st->last_L_frame_fx = (next_random() & 1) ? L_FRAME : L_FRAME16k;
    Word16 coder_type = (Word16)random_range(0, 5);
    if (st->core_fx == ACELP_CORE && !mode2 && !st->ppp_mode_fx && !st->nelp_mode_fx
        && st->core_brate_fx != 2400 && st->core_brate_fx != 0) {
        /* the key of a coder type, bandwidth, sharpening and rf flag that the section of the rate holds */
        key = pick_key(rate, -1);
        coder_type = (Word16)(key & 7);
        st->bwidth_fx = (Word16)((key >> 3) & 7);
        sharp = (Word16)((key >> 6) & 1);
        st->rf_mode = (Word16)((key >> 7) & 1);
    } else if (st->core_fx == HQ_CORE && !mode2 && rate <= 16400) {
        key = pick_key(rate, LR_MDCT);
        if (key < 0) { free(st); return case_signalling(); }
        st->bwidth_fx = (Word16)((key >> 3) & 7);
    }
    put1("mdct_sw", st->mdct_sw); put1("total_brate", st->total_brate_fx); put1("core_brate", st->core_brate_fx);
    put1("bwidth", st->bwidth_fx); put1("core", st->core_fx); put1("ppp_mode", st->ppp_mode_fx);
    put1("nelp_mode", st->nelp_mode_fx); put1("extl", st->extl_fx); put1("extl_brate", st->extl_brate_fx);
    put1("last_core", st->last_core_fx); put1("last_l_frame", st->last_L_frame_fx);
    put1("rf_mode", st->rf_mode); put1("coder_type", coder_type); put1("sharp", sharp);
    signalling_enc_fx(st, coder_type, sharp);
    arrow(); put_list(st); end_line();
    free(st);
}

static void case_tcx20(void)
{
    Encoder_State_fx *st = new_state();
    int push = random_range(0, 1);
    static const Word32 tcx_rates[] = {7200, 8000, 13200, 24400, 32000, 48000, 64000, 96000, 128000};
    Word32 rate = tcx_rates[random_range(0, 8)];
    st->core_fx = TCX_20_CORE;
    st->total_brate_fx = rate;
    st->core_brate_fx = rate;
    st->bwidth_fx = (Word16)random_range(0, 3);
    if (rate <= 16400) {
        Word32 key = pick_key(rate, LR_MDCT);
        if (key < 0) { free(st); return case_tcx20(); }
        st->bwidth_fx = (Word16)((key >> 3) & 7);
    }
    put1("total_brate", st->total_brate_fx); put1("core_brate", st->core_brate_fx);
    put1("bwidth", st->bwidth_fx); put1("push", push);
    Word16 bits = signalling_mode1_tcx20_enc(st, (Word16)push);
    arrow(); put1("bits", bits); put_list(st); end_line();
    free(st);
}

static void fill_rf_state(Encoder_State_fx *st)
{
    st->nb_subfr = (Word16)(next_random() & 1 ? 4 : 5);
    st->tcxltp = (Word8)random_range(0, 1);
    for (int i = 0; i < MAX_RF_FEC_OFFSET; i++) {
        st->rf_targetbits_buff[i] = random16();
        st->rf_indx_frametype[i] = (Word16)random_range(0, 7);
        for (int k = 0; k < 3; k++) st->rf_indx_lsf[i][k] = random16();
        for (int k = 0; k < NB_SUBFR16k; k++) {
            st->rf_indx_pitch[i][k] = random16(); st->rf_indx_fcb[i][k] = random16();
            st->rf_indx_gain[i][k] = random16(); st->rf_indx_ltfMode[i][k] = random16();
        }
        st->rf_indx_EsPred[i] = random16(); st->rf_indx_nelp_fid[i] = random16();
        st->rf_indx_nelp_iG1[i] = random16();
        st->rf_indx_nelp_iG2[i][0] = random16(); st->rf_indx_nelp_iG2[i][1] = random16();
        st->rf_indx_tbeGainFr[i] = random16();
        st->rf_clas[i] = (Word16)random_range(0, 7); st->rf_gain_tcx[i] = random16();
        st->rf_tcxltp_param[i] = random16();
    }
    st->rf_bwe_gainFr_ind = random16();
}

static void put_rf_state(const Encoder_State_fx *st)
{
    Word16 tmp[MAX_RF_FEC_OFFSET * NB_SUBFR16k];
    put16("targetbits", st->rf_targetbits_buff, MAX_RF_FEC_OFFSET);
    put16("frametype", st->rf_indx_frametype, MAX_RF_FEC_OFFSET);
    put16("lsf", &st->rf_indx_lsf[0][0], MAX_RF_FEC_OFFSET * 3);
    memcpy(tmp, st->rf_indx_pitch, sizeof(st->rf_indx_pitch)); put16("pitch", tmp, MAX_RF_FEC_OFFSET * NB_SUBFR16k);
    memcpy(tmp, st->rf_indx_fcb, sizeof(st->rf_indx_fcb)); put16("fcb", tmp, MAX_RF_FEC_OFFSET * NB_SUBFR16k);
    memcpy(tmp, st->rf_indx_gain, sizeof(st->rf_indx_gain)); put16("gain", tmp, MAX_RF_FEC_OFFSET * NB_SUBFR16k);
    memcpy(tmp, st->rf_indx_ltfMode, sizeof(st->rf_indx_ltfMode)); put16("ltf", tmp, MAX_RF_FEC_OFFSET * NB_SUBFR16k);
    put16("espred", st->rf_indx_EsPred, MAX_RF_FEC_OFFSET);
    put16("nelp_fid", st->rf_indx_nelp_fid, MAX_RF_FEC_OFFSET);
    put16("nelp_g1", st->rf_indx_nelp_iG1, MAX_RF_FEC_OFFSET);
    put16("nelp_g2", &st->rf_indx_nelp_iG2[0][0], MAX_RF_FEC_OFFSET * 2);
    put16("tbe", st->rf_indx_tbeGainFr, MAX_RF_FEC_OFFSET);
    put16("clas", st->rf_clas, MAX_RF_FEC_OFFSET);
    put16("gain_tcx", st->rf_gain_tcx, MAX_RF_FEC_OFFSET);
    put16("tcxltp_param", st->rf_tcxltp_param, MAX_RF_FEC_OFFSET);
}

static const Word16 fec_offsets[] = {0, 2, 3, 5, 7};

static void case_enc_prm_rf(void)
{
    Encoder_State_fx *st = new_state();
    fill_rf_state(st);
    Word16 offset = pick(fec_offsets, 5), frame_type = (Word16)random_range(0, 7);
    put1("nb_subfr", st->nb_subfr); put1("tcxltp", st->tcxltp); put1("rf_frame_type", frame_type);
    put1("fec_offset", offset);
    put16("lsf", &st->rf_indx_lsf[0][0], MAX_RF_FEC_OFFSET * 3);
    {
        Word16 tmp[MAX_RF_FEC_OFFSET * NB_SUBFR16k];
        memcpy(tmp, st->rf_indx_pitch, sizeof(tmp)); put16("pitch", tmp, MAX_RF_FEC_OFFSET * NB_SUBFR16k);
        memcpy(tmp, st->rf_indx_fcb, sizeof(tmp)); put16("fcb", tmp, MAX_RF_FEC_OFFSET * NB_SUBFR16k);
        memcpy(tmp, st->rf_indx_gain, sizeof(tmp)); put16("gain", tmp, MAX_RF_FEC_OFFSET * NB_SUBFR16k);
        memcpy(tmp, st->rf_indx_ltfMode, sizeof(tmp)); put16("ltf", tmp, MAX_RF_FEC_OFFSET * NB_SUBFR16k);
    }
    put16("espred", st->rf_indx_EsPred, MAX_RF_FEC_OFFSET);
    put16("nelp_fid", st->rf_indx_nelp_fid, MAX_RF_FEC_OFFSET);
    put16("nelp_g1", st->rf_indx_nelp_iG1, MAX_RF_FEC_OFFSET);
    put16("nelp_g2", &st->rf_indx_nelp_iG2[0][0], MAX_RF_FEC_OFFSET * 2);
    put16("tbe", st->rf_indx_tbeGainFr, MAX_RF_FEC_OFFSET);
    put16("clas", st->rf_clas, MAX_RF_FEC_OFFSET);
    put16("gain_tcx", st->rf_gain_tcx, MAX_RF_FEC_OFFSET);
    put16("tcxltp_param", st->rf_tcxltp_param, MAX_RF_FEC_OFFSET);
    enc_prm_rf(st, frame_type, offset);
    arrow(); put_list(st); end_line();
    free(st);
}

static void case_signalling_rf(void)
{
    Encoder_State_fx *st = new_state();
    fill_rf_state(st);
    st->rf_fec_offset = pick(fec_offsets, 5);
    st->rf_mode = (Word16)random_range(0, 1);
    put1("nb_subfr", st->nb_subfr); put1("tcxltp", st->tcxltp); put1("rf_mode", st->rf_mode);
    put1("fec_offset", st->rf_fec_offset); put1("bwe_gain", st->rf_bwe_gainFr_ind);
    put_rf_state(st);
    signalling_enc_rf(st);
    arrow(); put_rf_state(st); put_list(st); end_line();
    free(st);
}

#define OLD_WTDA 960

static void case_wb_bwe(void)
{
    Encoder_State_fx *st = new_state();
    Word16 speech[320];
    int frames = random_range(1, 4), random_init = (int)(next_random() & 1);
    Word16 coder_type = (Word16)random_range(0, 5);
    st->total_brate_fx = (next_random() % 5) ? 13200 : pick_rate();
    st->extl_fx = WB_BWE;
    st->last_extl_fx = (next_random() & 1) ? WB_BWE : (Word16)random_range(-1, 6);
    st->prev_mode_fx = (Word16)random_range(0, 3);
    st->modeCount_fx = (Word16)random_range(0, (next_random() & 3) ? 1 : 13);
    st->prev_L_swb_norm1_fx = (Word16)random_range(8, 24);
    if (random_init) {
        for (int i = 0; i < 36; i++) st->old_input_wb_fx[i] = (Word16)random_range(-4000, 4000);
        st->Q_old_wtda = (Word16)random_range(0, 15);
        for (int i = 0; i < OLD_WTDA; i++) st->L_old_wtda_swb_fx[i] = (Word16)random_range(-6000, 6000);
    }
    put1("frames", frames); put1("coder_type", coder_type); put1("total_brate", st->total_brate_fx);
    put1("last_extl", st->last_extl_fx); put1("prev_mode", st->prev_mode_fx);
    put1("mode_count", st->modeCount_fx); put1("prev_norm", st->prev_L_swb_norm1_fx);
    put1("random_init", random_init); put1("q_old_wtda", st->Q_old_wtda);
    put16("old_input", st->old_input_wb_fx, 36); put16("old_wtda", st->L_old_wtda_swb_fx, OLD_WTDA);
    printf(" speech=");
    int prev_frame_exp = random_range(4, 12);
    for (int f = 0; f < frames; f++) {
        /* a band-limited-ish random signal, of a loudness that changes from frame to frame */
        int magnitude = random_range(1, 1 << prev_frame_exp);
        if (next_random() % 5 == 0) prev_frame_exp = random_range(4, 14);
        random_signal(speech, 320, magnitude);
        for (int i = 0; i < 320; i++) printf((f || i) ? ",%d" : "%d", speech[i]);
        Word16 saved[320];
        memcpy(saved, speech, sizeof(saved));
        wb_bwe_enc_fx(st, speech, coder_type);
        (void)saved;
    }
    arrow(); put_list(st);
    put1("prev_mode", st->prev_mode_fx); put1("mode_count", st->modeCount_fx);
    put1("prev_norm", st->prev_L_swb_norm1_fx); put1("q_old_wtda", st->Q_old_wtda);
    put16("old_input", st->old_input_wb_fx, 36); put16("old_wtda", st->L_old_wtda_swb_fx, OLD_WTDA);
    end_line();
    free(st);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } table[] = {
        {"decision_matrix", case_decision_matrix}, {"signalling", case_signalling}, {"tcx20", case_tcx20},
        {"enc_prm_rf", case_enc_prm_rf}, {"signalling_rf", case_signalling_rf}, {"wb_bwe", case_wb_bwe},
    };
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (size_t t = 0; t < sizeof(table) / sizeof(table[0]); t++) {
        if (strcmp(argv[2], table[t].name)) continue;
        for (long i = 0, n = atol(argv[3]); i < n; i++) table[t].fn();
        return 0;
    }
    fprintf(stderr, "unknown function %s\n", argv[2]);
    return 2;
}
