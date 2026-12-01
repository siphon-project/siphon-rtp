/* Function-level oracle for the encoder's pitch bundle:
 *   lib_enc/pitch_ol.c      pitch_ol_fx and its statics (find_mult_fx, pitch_neighbour_fx,
 *                           pitch_coherence_fx, LP_Decim2_Copy, Dot_product12_OL[_back])
 *   lib_enc/find_wsp_fx.c, cor_shif_fx.c, scale_enc_fx.c, lp_exc_e_fx.c, gp_clip_fx.c
 *   lib_enc/pit_enc_fx.c    pit_encode_fx, pit_Q_enc_fx, pit16k_Q_enc_fx, abs_pit_enc_fx,
 *                           delta_pit_enc_fx, pitch_fr4_fx, norm_corr_fx
 *
 *   fn_enc_pitch corpus FUNCTION COUNT SEED
 *
 * Inputs are what the encoder feeds each function: periodic and noisy signals at the working
 * scaling (12 bits), the memories in their ranges, and every mode the call sites use. The inputs
 * that real encoder runs produce are replayed by fn_enc_pitch_capture. `Overflow` after the call
 * is an output wherever the reference reads it back (corr_xy1_fx).
 */
#include "harness.h"
#include "prot_fx.h"
#include "cnst_fx.h"
#include "rom_enc_fx.h"
#include "../../c-code/lib_enc/pitch_ol.c"

#define STATE_LIST 2048

static Indice_fx list_storage[MAX_NUM_INDICES];

static Encoder_State_fx *new_state(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    memset(list_storage, 0, sizeof(list_storage));
    st->ind_list_fx = list_storage;
    reset_indices_enc_fx(st);
    return st;
}

/* The used slots of the list as three columns (slot, value, width), and the counters. */
static void put_list(const Encoder_State_fx *st)
{
    printf(" slot=");
    int first = 1;
    for (int i = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%d" : ",%d", i); first = 0; }
    printf(" value=");
    first = 1;
    for (int i = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%u" : ",%u", (unsigned)st->ind_list_fx[i].value); first = 0; }
    printf(" width=");
    first = 1;
    for (int i = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%d" : ",%d", st->ind_list_fx[i].nb_bits); first = 0; }
    put1("next_ind", st->next_ind_fx);
    put1("last_ind", st->last_ind_fx);
    put1("nb_bits_tot", st->nb_bits_tot_fx);
}

/* Put a few random indices in the list first, as the frame's earlier fields would be. */
static void prefill_list(Encoder_State_fx *st)
{
    int n = random_range(0, 3);
    for (int i = 0; i < n; i++) push_indice_fx(st, random_range(0, 20) + (i ? 0 : 0), (UWord16)(next_random() & 7), 3);
}

static void read_list_inputs(const Encoder_State_fx *st) { put_list(st); }

/* -------- signals -------- */

/* Pulse train of the given period (a glottal-like shape) with noise, peak about `amplitude`. */
static void voiced_signal(Word16 *x, int n, int period, int amplitude, int noise)
{
    static const int shape[8] = {1000, 700, 300, -200, -500, -300, -100, 0};
    int phase = random_range(0, period - 1);
    for (int i = 0; i < n; i++) {
        int position = (i + phase) % period;
        int v = position < 8 ? shape[position] * amplitude / 1000 : 0;
        if (position >= 8 && position < 16) v = -shape[position - 8] * amplitude / 3000;
        v += random_range(-noise, noise);
        if (v > 32767) v = 32767;
        if (v < -32768) v = -32768;
        x[i] = (Word16)v;
    }
}

/* A signal of one of several kinds, at most `amplitude` in magnitude. */
static void any_signal(Word16 *x, int n, int amplitude)
{
    switch (next_random() % 5) {
    case 0: voiced_signal(x, n, random_range(20, 230), amplitude, amplitude / 20 + 1); break;
    case 1: voiced_signal(x, n, random_range(20, 90), amplitude, amplitude / 4 + 1); break;
    case 2: random_signal(x, n, amplitude); break;
    case 3: for (int i = 0; i < n; i++) x[i] = (Word16)random_range(-amplitude, amplitude); break;
    default: memset(x, 0, n * sizeof(Word16)); break;
    }
}

static Word32 acelp_rate(void)
{
    static const Word32 rates[] = {6600, 7200, 8000, 8850, 9600, 12650, 13200, 14250, 15850, 16400, 18250, 19850, 23050, 23850, 24400, 32000};
    return rates[next_random() % (sizeof(rates) / sizeof(rates[0]))];
}

static Word32 amr_wb_rate(void)
{
    static const Word32 rates[] = {6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850};
    return rates[next_random() % (sizeof(rates) / sizeof(rates[0]))];
}

/* -------- pitch_ol.c -------- */

static void case_find_mult(void)
{
    static const Word16 pit_max_set[] = {11, 16, 21, 31, 40, 61, 77, 115};
    Word16 fac = (Word16)random_range(500, 8000), pitch0 = (Word16)random_range(10, 115), pitch1 = (Word16)random_range(10, 115);
    Word16 pit_max0 = pit_max_set[next_random() % 8];
    Word16 corr = (Word16)random_range(-4096, 8191), old_pitch = (Word16)random_range(0, 115), old_corr = (Word16)random_range(0, 32767);
    if (next_random() & 1) old_corr = (Word16)random_range(19658, 19662); /* the 0.6 threshold */
    if (next_random() % 3 == 0) old_pitch = (Word16)((pitch0 * 32768 / 13107) + random_range(-1, 1)); /* pitch0 against 0.4 old_pitch */
    Word16 delta = 2, step = (next_random() & 1) ? 1 : 2;
    put1("fac", fac); put1("pitch0", pitch0); put1("pitch1", pitch1); put1("pit_max0", pit_max0); put1("corr", corr);
    put1("old_pitch", old_pitch); put1("old_corr", old_corr); put1("delta", delta); put1("step", step);
    find_mult_fx(&fac, pitch0, pitch1, pit_max0, &corr, &old_pitch, &old_corr, delta, step);
    arrow(); put1("fac", fac); put1("corr", corr); end_line();
}

static void case_pitch_neighbour(void)
{
    Word16 sect0 = (Word16)(next_random() & 1), pitch_tmp[6], pitch[3][8], corr_tmp[6], corr[3][8], thres1[6], ind_tmp[6];
    for (int i = 0; i < 6; i++) {
        pitch_tmp[i] = (Word16)random_range(10, 115);
        corr_tmp[i] = (Word16)(next_random() % 5 ? random_range(0, 32767) : random_range(16000, 17000));
        thres1[i] = mult(THRES1, corr_tmp[i]);
        ind_tmp[i] = (Word16)(i < 3 ? random_range(sect0, 3) : random_range(4 + sect0, 7));
    }
    for (int i = 0; i < 3; i++) for (int j = 0; j < 8; j++) {
        pitch[i][j] = (Word16)(next_random() % 3 ? pitch_tmp[(i + j) % 6] + random_range(-16, 16) : random_range(10, 115));
        if (pitch[i][j] < 8) pitch[i][j] = 8;
        corr[i][j] = (Word16)random_range(-4096, 8191);
    }
    put1("sect0", sect0); put16("pitch_tmp", pitch_tmp, 6); put16("pitch", &pitch[0][0], 24); put16("corr_tmp", corr_tmp, 6);
    put16("corr", &corr[0][0], 24); put16("thres1", thres1, 6); put16("ind_tmp", ind_tmp, 6);
    pitch_neighbour_fx(sect0, pitch_tmp, pitch, corr_tmp, corr, thres1, ind_tmp);
    arrow(); put16("corr", &corr[0][0], 24); end_line();
}

static void case_pitch_coherence(void)
{
    Word16 pitch0 = (Word16)random_range(-5, 250), pitch1 = (Word16)(next_random() % 3 ? pitch0 + random_range(-20, 20) : random_range(-5, 250));
    Word16 fac_max = (Word16)(next_random() & 1 ? COH_FAC : random_range(4096, 8192)), diff_max = (Word16)(next_random() & 1 ? DELTA_COH : random_range(1, 30));
    put1("pitch0", pitch0); put1("pitch1", pitch1); put1("fac_max", fac_max); put1("diff_max", diff_max);
    Word16 r = pitch_coherence_fx(pitch0, pitch1, fac_max, diff_max);
    arrow(); put1("result", r); end_line();
}

static void case_lp_decim2_copy(void)
{
    static const Word16 lengths[] = {256, 112, 255, 111, 4, 6};
    Word16 l = lengths[next_random() % 6], x[256], y[130], mem[3];
    any_signal(x, 256, next_random() & 1 ? 4095 : 32767);
    for (int i = 0; i < 3; i++) mem[i] = (Word16)random_range(-4095, 4095);
    memset(y, 0, sizeof(y));
    put1("l", l); put16("x", x, l); put16("mem", mem, 3);
    LP_Decim2_Copy(x, y, l, mem);
    arrow(); put16("y", y, (l + 1) / 2); put16("mem", mem, 3); end_line();
}

static void case_dot_product12_ol(int backward)
{
    static const Word16 sub_a[] = {40, 40, 40, 62, 62, 115, 115}, sub_b[] = {40, 40, 50, 50, 80, 80, 115};
    Word16 x[130], y[130], sum1 = 0, exp = 0, exp2 = 0;
    int j = next_random() % 7;
    Word16 lg = next_random() & 1 ? sub_a[j] : sub_b[j], lg2 = next_random() & 1 ? sub_b[j] : sub_a[j];
    int amplitude = next_random() % 4 ? 4095 : 32767;
    any_signal(x, 130, amplitude); any_signal(y, 130, amplitude);
    put1("lg", lg); put1("lg2", lg2); put16("x", x, 130); put16("y", y, 130);
    Word32 r = backward ? Dot_product12_OL_back(&sum1, x + 129, y + 129, lg, lg2, &exp, &exp2)
                        : Dot_product12_OL(&sum1, x, y, lg, lg2, &exp, &exp2);
    arrow(); put1("result", r); put1("sum1", sum1); put1("exp", exp); put1("exp2", exp2); end_line();
}

static void case_pitch_ol(void)
{
    Word16 pitch[3] = {0, 0, 0}, voicing[3] = {0, 0, 0}, wsp[L_FRAME + L_LOOK_12k8], st_old_wsp2[(L_WSP_MEM - L_INTERPOL) / OPL_DECIM], mem_decim2[3];
    Word16 history[L_WSP_MEM];
    Word16 old_pitch, old_corr, corr_shift, old_thres, delta_pit, relE, last_class, bwidth, sc_vbr;
    int amplitude = (int)random_range(200, 4095);
    int kind = next_random() % 6, period = random_range(20, 230);
    if (kind < 4) {
        /* one voiced signal across the memory and the frame, so the pitch is continuous */
        Word16 signal[L_WSP_MEM + L_FRAME + L_LOOK_12k8];
        voiced_signal(signal, L_WSP_MEM + L_FRAME + L_LOOK_12k8, period, amplitude, amplitude / 25 + 1);
        memcpy(history, signal, sizeof(history));
        memcpy(wsp, signal + L_WSP_MEM, sizeof(wsp));
    } else {
        any_signal(history, L_WSP_MEM, amplitude);
        any_signal(wsp, L_FRAME + L_LOOK_12k8, amplitude);
    }
    for (int i = 0; i < (L_WSP_MEM - L_INTERPOL) / OPL_DECIM; i++) st_old_wsp2[i] = history[2 * i + 1];
    for (int i = 0; i < 3; i++) mem_decim2[i] = history[L_WSP_MEM - 3 + i];
    old_pitch = (Word16)(next_random() % 4 == 0 ? 0 : (kind < 4 && next_random() % 3 ? period / 2 + random_range(-2, 2) : random_range(10, 115)));
    if (old_pitch < 0) old_pitch = 0;
    old_corr = (Word16)random_range(0, 32767);
    corr_shift = (Word16)(next_random() & 1 ? 0 : random_range(0, 8192));
    old_thres = (Word16)(next_random() % 3 ? random_range(0, 22938) : 0);
    delta_pit = (Word16)random_range(-14, 14);
    relE = (Word16)random_range(-4000, 1500);
    last_class = (Word16)random_range(0, 6);
    bwidth = (Word16)random_range(0, 2);
    sc_vbr = (Word16)(next_random() & 1);
    put16("wsp", wsp, L_FRAME + L_LOOK_12k8); put16("st_old_wsp2", st_old_wsp2, (L_WSP_MEM - L_INTERPOL) / OPL_DECIM);
    put16("mem_decim2", mem_decim2, 3); put1("old_pitch", old_pitch); put1("old_corr", old_corr); put1("corr_shift", corr_shift);
    put1("old_thres", old_thres); put1("delta_pit", delta_pit); put1("relE", relE); put1("last_class", last_class);
    put1("bwidth", bwidth); put1("sc_vbr", sc_vbr);
    pitch_ol_fx(pitch, voicing, &old_pitch, &old_corr, corr_shift, &old_thres, &delta_pit, st_old_wsp2, wsp, mem_decim2, relE, last_class, bwidth, sc_vbr);
    arrow(); put16("pitch", pitch, 3); put16("voicing", voicing, 3); put1("old_pitch", old_pitch); put1("old_corr", old_corr);
    put1("old_thres", old_thres); put1("delta_pit", delta_pit); put16("st_old_wsp2", st_old_wsp2, (L_WSP_MEM - L_INTERPOL) / OPL_DECIM);
    put16("mem_decim2", mem_decim2, 3); end_line();
}

/* -------- find_wsp_fx.c, cor_shif_fx.c -------- */

static void case_find_wsp(void)
{
    Word16 az[5 * (M + 1)], aw[5 * (M + 1)], speech[M + 320 + 160], wsp[320 + 160], mem_wsp;
    Word16 l_frame = next_random() & 1 ? L_FRAME : L_FRAME16k, lookahead = next_random() % 5 == 0 ? 0 : (l_frame == L_FRAME ? L_LOOK_12k8 : L_LOOK_16k);
    Word16 nb_subfr = l_frame == L_FRAME ? NB_SUBFR : NB_SUBFR16k, gamma = (Word16)(next_random() & 1 ? GAMMA1 : random_range(20000, 32767));
    Word16 preemph_fac = (Word16)(next_random() & 1 ? TILT_FAC_FX : random_range(0, 32767));
    for (int k = 0; k < nb_subfr; k++) {
        az[k * (M + 1)] = 4096;
        for (int i = 1; i <= M; i++) az[k * (M + 1) + i] = (Word16)(next_random() % 8 ? random_range(-5000, 5000) / (1 + i / 4) : random16());
    }
    any_signal(speech, M + l_frame + lookahead, next_random() & 1 ? 4095 : 16383);
    mem_wsp = (Word16)random_range(-4095, 4095);
    memset(wsp, 0, sizeof(wsp));
    put16("az", az, nb_subfr * (M + 1)); put16("speech", speech, M + l_frame + lookahead); put1("mem_wsp", mem_wsp);
    put1("preemph_fac", preemph_fac); put1("l_frame", l_frame); put1("lookahead", lookahead); put1("gamma", gamma); put1("nb_subfr", nb_subfr);
    find_wsp(az, speech + M, wsp, &mem_wsp, preemph_fac, l_frame, lookahead, L_SUBFR, aw, gamma, nb_subfr);
    arrow(); put16("wsp", wsp, l_frame + lookahead); put1("mem_wsp", mem_wsp); put16("aw", aw, nb_subfr * (M + 1)); end_line();
}

static void case_correlation_shift(void)
{
    /* every 16-bit value once (in a fixed order), then random ones */
    static long sweep;
    Word16 noise = (Word16)(sweep < 65536 ? (sweep * 40503) : (next_random() % 3 ? random_range(6000, 12000) : random16()));
    sweep++;
    put1("noise", noise);
    Word16 r = correlation_shift_fx(noise);
    arrow(); put1("result", r); end_line();
}

/* -------- scale_enc_fx.c -------- */

static void case_scale_wsp(void)
{
    enum { MEMORY = L_WSP_MEM, DECIM = (L_WSP_MEM - L_INTERPOL) / OPL_DECIM };
    Word16 buffer[MEMORY + L_FRAME + L_LOOK_12k8], old_wsp[DECIM], mem_decim2[3], old_wsp12k8[MEMORY];
    Word16 old_wsp_max, shift = 0, q_exp, old_wsp_shift, len = (Word16)(next_random() & 1 ? L_FRAME + L_LOOK_12k8 : L_FRAME);
    Word16 *wsp = buffer + MEMORY;
    memset(buffer, 0, sizeof(buffer));
    any_signal(wsp, len, next_random() % 3 ? 4095 : 16383);
    any_signal(old_wsp, DECIM, 4095); any_signal(old_wsp12k8, MEMORY, 4095);
    for (int i = 0; i < 3; i++) mem_decim2[i] = (Word16)random_range(-4095, 4095);
    old_wsp_max = (Word16)random_range(0, 20000); q_exp = (Word16)random_range(-4, 4); old_wsp_shift = (Word16)random_range(-3, 0);
    put16("wsp", wsp, len); put1("old_wsp_max", old_wsp_max); put1("q_exp", q_exp); put1("old_wsp_shift", old_wsp_shift);
    put16("old_wsp", old_wsp, DECIM); put16("mem_decim2", mem_decim2, 3); put16("old_wsp12k8", old_wsp12k8, MEMORY); put1("len", len);
    Scale_wsp(wsp, &old_wsp_max, &shift, &q_exp, &old_wsp_shift, old_wsp, mem_decim2, old_wsp12k8, len);
    arrow(); put16("wsp", buffer, MEMORY + len); put1("old_wsp_max", old_wsp_max); put1("shift", shift); put1("q_exp", q_exp);
    put1("old_wsp_shift", old_wsp_shift); put16("old_wsp", old_wsp, DECIM); put16("mem_decim2", mem_decim2, 3);
    put16("old_wsp12k8", old_wsp12k8, MEMORY); end_line();
}

static void case_preemph_scaled(void)
{
    Word16 speech[L_FRAME16k], q_new, mem_preemph, q_max[L_Q_MEM], factor = (Word16)(next_random() & 1 ? PREEMPH_FAC : random_range(0, 32767));
    Word16 bits = (Word16)random_range(0, 1), bit1 = (Word16)random_range(0, 2), lframe = (Word16)(next_random() & 1 ? L_FRAME : L_FRAME16k);
    Word16 last_coder_type = (Word16)random_range(0, 5), search = (Word16)(next_random() % 4 ? 1 : 0);
    any_signal(speech, lframe, next_random() % 3 ? 16383 : (next_random() & 1 ? 100 : 1));
    q_new = (Word16)random_range(0, 12); mem_preemph = (Word16)random_range(-16383, 16383);
    for (int i = 0; i < L_Q_MEM; i++) q_max[i] = (Word16)random_range(0, 12);
    put16("speech", speech, lframe); put1("q_new", q_new); put1("mem_preemph", mem_preemph); put16("q_max", q_max, L_Q_MEM);
    put1("factor", factor); put1("bits", bits); put1("bit1", bit1); put1("lframe", lframe); put1("last_coder_type", last_coder_type); put1("search", search);
    Preemph_scaled(speech, &q_new, &mem_preemph, q_max, factor, bits, bit1, L_Q_MEM, lframe, last_coder_type, search);
    arrow(); put16("speech", speech, lframe); put1("q_new", q_new); put1("mem_preemph", mem_preemph); put16("q_max", q_max, L_Q_MEM); end_line();
}

static void case_scale_mem_pre_proc(void)
{
    Word16 ini_frame = (Word16)random_range(0, 1), q_exp = (Word16)random_range(-3, 3), q_new = (Word16)random_range(0, 12), old_speech[L_INP_MEM], mem_wsp = (Word16)random_range(-4095, 4095);
    Word32 enr_o[NB_BANDS], bckr[NB_BANDS], ave_enr[NB_BANDS], ave_enr2[NB_BANDS], bands1[NB_BANDS], bands2[NB_BANDS], bin_e[L_FFT / 2];
    int use_old_speech = (int)(next_random() & 1);
    any_signal(old_speech, L_INP_MEM, 16383);
    Word32 *vectors[7] = {enr_o, bckr, ave_enr, ave_enr2, bands1, bands2, bin_e};
    for (int v = 0; v < 7; v++) for (int i = 0; i < (v == 6 ? L_FFT / 2 : NB_BANDS); i++)
        vectors[v][i] = next_random() % 5 ? (Word32)random_range(0, 1 << 24) : random32() & 0x7fffffff;
    put1("ini_frame", ini_frame); put1("q_exp", q_exp); put1("q_new", q_new); put1("use_old_speech", use_old_speech); put16("old_speech", old_speech, L_INP_MEM);
    put1("mem_wsp", mem_wsp);
    put32("enr_o", enr_o, NB_BANDS); put32("bckr", bckr, NB_BANDS); put32("ave_enr", ave_enr, NB_BANDS); put32("ave_enr2", ave_enr2, NB_BANDS);
    put32("bands1", bands1, NB_BANDS); put32("bands2", bands2, NB_BANDS); put32("bin_e", bin_e, L_FFT / 2);
    Word32 e_min = Scale_mem_pre_proc(ini_frame, q_exp, &q_new, use_old_speech ? old_speech : NULL, &mem_wsp, enr_o, bckr, ave_enr, ave_enr2, bands1, bands2, bin_e);
    arrow(); put1("e_min", e_min); put1("q_new", q_new); put16("old_speech", old_speech, L_INP_MEM); put1("mem_wsp", mem_wsp);
    put32("enr_o", enr_o, NB_BANDS); put32("bckr", bckr, NB_BANDS); put32("ave_enr", ave_enr, NB_BANDS); put32("ave_enr2", ave_enr2, NB_BANDS);
    put32("bands1", bands1, NB_BANDS); put32("bands2", bands2, NB_BANDS); put32("bin_e", bin_e, L_FFT / 2); end_line();
}

static void case_scale_mem_enc(void)
{
    enum { LP = 173 };
    Word16 q_exp = (Word16)random_range(-3, 3), old_speech16k[L_INP_MEM], old_exc[L_EXC_MEM], old_bwe_exc[PIT16k_MAX * 2], mem_w0, mem_syn[M], mem_syn2[M], mem_deemp, last_exc_dct_in[L_FRAME], old_input_lp[LP];
    any_signal(old_speech16k, L_INP_MEM, 16383); any_signal(old_exc, L_EXC_MEM, 8000); any_signal(old_bwe_exc, PIT16k_MAX * 2, 8000);
    any_signal(mem_syn, M, 8000); any_signal(mem_syn2, M, 8000); any_signal(last_exc_dct_in, L_FRAME, 8000); any_signal(old_input_lp, LP, 16383);
    mem_w0 = (Word16)random_range(-8000, 8000); mem_deemp = (Word16)random_range(-8000, 8000);
    put1("q_exp", q_exp); put16("old_speech16k", old_speech16k, L_INP_MEM); put16("old_exc", old_exc, L_EXC_MEM); put16("old_bwe_exc", old_bwe_exc, PIT16k_MAX * 2);
    put1("mem_w0", mem_w0); put16("mem_syn", mem_syn, M); put16("mem_syn2", mem_syn2, M); put1("mem_deemp", mem_deemp);
    put16("last_exc_dct_in", last_exc_dct_in, L_FRAME); put16("old_input_lp", old_input_lp, LP);
    Scale_mem_enc(q_exp, old_speech16k, old_exc, old_bwe_exc, &mem_w0, mem_syn, mem_syn2, &mem_deemp, last_exc_dct_in, old_input_lp);
    arrow(); put16("old_speech16k", old_speech16k, L_INP_MEM); put16("old_exc", old_exc, L_EXC_MEM); put16("old_bwe_exc", old_bwe_exc, PIT16k_MAX * 2);
    put1("mem_w0", mem_w0); put16("mem_syn", mem_syn, M); put16("mem_syn2", mem_syn2, M); put1("mem_deemp", mem_deemp);
    put16("last_exc_dct_in", last_exc_dct_in, L_FRAME); put16("old_input_lp", old_input_lp, LP); end_line();
}

/* -------- gp_clip_fx.c -------- */

static void random_gp_mem(Word16 *mem)
{
    mem[0] = (Word16)random_range(0, 384); mem[1] = (Word16)random_range(9830, 20000); mem[2] = (Word16)random_range(-3000, 3000);
    mem[3] = (Word16)random_range(0, 60); mem[4] = (Word16)random_range(0, 16384); mem[5] = (Word16)random_range(0, 16384);
}

static void case_gp_clip(void)
{
    Word16 voicing[3], xn[L_SUBFR], mem[6], coder_type = (Word16)random_range(0, 5), q_new = (Word16)random_range(0, 14);
    Word16 i_subfr = (Word16)(64 * random_range(0, 3));
    Word32 core_brate = next_random() % 3 ? amr_wb_rate() : acelp_rate();
    for (int i = 0; i < 3; i++) voicing[i] = (Word16)random_range(0, 32767);
    any_signal(xn, L_SUBFR, next_random() % 3 ? 4095 : 32767); random_gp_mem(mem);
    if (next_random() & 1) {
        /* put the previous energy exactly at, and one either side of, the 6 dB drop threshold */
        Word16 probe[6];
        memcpy(probe, mem, sizeof(probe));
        gp_clip_fx(core_brate, voicing, i_subfr, coder_type, xn, probe, q_new);
        mem[2] = (Word16)(probe[2] + 1536 + random_range(-1, 1));
    }
    put1("core_brate", core_brate); put16("voicing", voicing, 3); put1("i_subfr", i_subfr); put1("coder_type", coder_type); put16("xn", xn, L_SUBFR);
    put16("mem", mem, 6); put1("q_new", q_new);
    Word16 r = gp_clip_fx(core_brate, voicing, i_subfr, coder_type, xn, mem, q_new);
    arrow(); put1("result", r); put16("mem", mem, 6); end_line();
}

static void case_gp_clip_test_isf(void)
{
    Word16 isf[M], mem[6], opt = (Word16)(next_random() & 1);
    Word32 core_brate = next_random() % 3 ? amr_wb_rate() : acelp_rate();
    int value = 0;
    for (int i = 0; i < M; i++) { value += random_range(0, 2000); isf[i] = (Word16)(value > 16383 ? 16383 : value); }
    random_gp_mem(mem);
    put1("core_brate", core_brate); put16("isf", isf, M); put16("mem", mem, 6); put1("opt", opt);
    gp_clip_test_isf_fx(core_brate, isf, mem, opt);
    arrow(); put16("mem", mem, 6); end_line();
}

static void case_gp_clip_test_gain_pit(void)
{
    Word16 gain_pit = (Word16)random_range(0, 19661), mem[6];
    Word32 core_brate = next_random() % 3 ? amr_wb_rate() : acelp_rate();
    random_gp_mem(mem);
    put1("core_brate", core_brate); put1("gain_pit", gain_pit); put16("mem", mem, 6);
    gp_clip_test_gain_pit_fx(core_brate, gain_pit, mem);
    arrow(); put16("mem", mem, 6); end_line();
}

/* -------- lp_exc_e_fx.c -------- */

/* A weighted-filter impulse response in Q(14+shift): decaying, first tap near 1.0. */
static void impulse_response(Word16 *h, int n, int amplitude)
{
    for (int i = 0; i < n; i++) h[i] = (Word16)(random_range(-amplitude, amplitude) / (1 + i / 2));
    h[0] = (Word16)(amplitude / 2 + random_range(0, amplitude / 2));
}

static void case_corr_xy1(void)
{
    Word16 xn[320], y1[320], g_corr[4] = {0, 0, 0, 0}, l_subfr = (Word16)(next_random() % 3 ? L_SUBFR : (next_random() & 1 ? 128 : 160)), norm_flag = (Word16)(next_random() & 1);
    int amplitude = next_random() % 3 == 0 ? 32767 : (next_random() & 1 ? 8000 : 2048);
    any_signal(xn, l_subfr, amplitude);
    if (next_random() % 3 == 0) memcpy(y1, xn, sizeof(Word16) * l_subfr); else any_signal(y1, l_subfr, amplitude);
    if (next_random() % 4 == 0) for (int i = 0; i < l_subfr; i++) y1[i] = (Word16)(xn[i] / 2 + random_range(-100, 100));
    put16("xn", xn, l_subfr); put16("y1", y1, l_subfr); put1("l_subfr", l_subfr); put1("norm_flag", norm_flag);
    Overflow = 0;
    Word16 gain = corr_xy1_fx(xn, y1, g_corr, l_subfr, norm_flag);
    arrow(); put1("gain", gain); put16("g_corr", g_corr, 4); put1("overflow", Overflow); end_line();
}

static void case_lp_filt_exc_enc(void)
{
    enum { PAD = 8 };
    Word16 exc_buffer[PAD + 5 * L_SUBFR + 8], h1[320], xn[320], y1[320], xn2[320], g_corr[4] = {0, 0, 0, 0};
    Word16 codec_mode = (Word16)(next_random() & 1 ? MODE1 : MODE2), opt_amr_wb = (Word16)(codec_mode == MODE1 && next_random() & 1);
    Word16 coder_type = (Word16)(opt_amr_wb ? -1 : (next_random() % 8 == 0 ? 100 : random_range(0, 5)));
    Word16 l_subfr = (Word16)(next_random() % 4 ? L_SUBFR : (next_random() & 1 ? 128 : 160)), l_frame = (Word16)(next_random() & 1 ? L_FRAME : L_FRAME16k);
    Word16 clip_gain = (Word16)random_range(0, 2), gain_pit = (Word16)random_range(-100, 100), lp_flag = (Word16)random_range(0, 2);
    Word16 i_subfr = (Word16)(l_subfr == L_SUBFR ? 64 * random_range(0, 3) : 0);
    Word32 core_brate = opt_amr_wb ? amr_wb_rate() : acelp_rate();
    int amplitude = next_random() % 4 == 0 ? 20000 : (next_random() & 1 ? 4000 : 1500);
    Word16 *exc = exc_buffer + PAD;
    any_signal(exc_buffer, PAD + i_subfr + l_subfr + 4, amplitude);
    impulse_response(h1, l_subfr, next_random() % 4 == 0 ? 32000 : 16384);
    any_signal(xn, l_subfr, amplitude);
    if (next_random() % 3 == 0) for (int i = 0; i < l_subfr; i++) xn[i] = (Word16)(exc[i_subfr + i] / 2 + random_range(-50, 50));
    memset(y1, 0, sizeof(y1)); memset(xn2, 0, sizeof(xn2));
    put1("codec_mode", codec_mode); put1("core_brate", core_brate); put1("opt_amr_wb", opt_amr_wb); put1("coder_type", coder_type); put1("i_subfr", i_subfr);
    put16("exc", exc_buffer, PAD + i_subfr + l_subfr + 4); put16("h1", h1, l_subfr); put16("xn", xn, l_subfr);
    put1("l_subfr", l_subfr); put1("l_frame", l_frame); put1("clip_gain", clip_gain); put1("gain_pit", gain_pit); put1("lp_flag", lp_flag);
    Word16 select = lp_filt_exc_enc_fx(codec_mode, core_brate, opt_amr_wb, coder_type, i_subfr, exc, h1, xn, y1, xn2, l_subfr, l_frame, g_corr, clip_gain, &gain_pit, &lp_flag);
    arrow(); put1("select", select); put16("exc", exc_buffer, PAD + i_subfr + l_subfr + 4); put16("y1", y1, l_subfr); put16("xn2", xn2, l_subfr);
    put16("g_corr", g_corr, 4); put1("gain_pit", gain_pit); put1("lp_flag", lp_flag); end_line();
}

/* -------- pit_enc_fx.c -------- */

static void case_abs_pit_enc(void)
{
    static const Word16 steps[] = {0, 2, 4};
    Word16 fr_steps = steps[next_random() % 3], limit_flag = (Word16)random_range(0, 2);
    Word16 t0 = (Word16)random_range(limit_flag == 0 ? PIT_MIN : (limit_flag == 1 ? PIT_MIN_EXTEND : PIT_MIN_DOUBLEEXTEND), PIT_MAX), t0_frac = (Word16)random_range(0, 3);
    put1("fr_steps", fr_steps); put1("limit_flag", limit_flag); put1("t0", t0); put1("t0_frac", t0_frac);
    Word16 r = abs_pit_enc_fx(fr_steps, limit_flag, t0, t0_frac);
    arrow(); put1("result", r); end_line();
}

static void case_delta_pit_enc(void)
{
    static const Word16 steps[] = {0, 2, 4, 1};
    Word16 fr_steps = steps[next_random() % 4], t0_min = (Word16)random_range(17, 200), t0 = (Word16)(t0_min + random_range(0, 20)), t0_frac = (Word16)random_range(0, 3);
    put1("fr_steps", fr_steps); put1("t0", t0); put1("t0_frac", t0_frac); put1("t0_min", t0_min);
    Word16 r = delta_pit_enc_fx(fr_steps, t0, t0_frac, t0_min);
    arrow(); put1("result", r); end_line();
}

/* The excitation (with history), target and impulse response of a closed-loop search. */
enum { EXC_HISTORY = 320, EXC_LENGTH = EXC_HISTORY + L_FRAME16k };

static void closed_loop_signals(Word16 *exc_buffer, Word16 *h, Word16 *xn, int l_subfr, int period)
{
    int amplitude = next_random() % 4 == 0 ? 20000 : (next_random() & 1 ? 6000 : 1500);
    if (next_random() % 5) voiced_signal(exc_buffer, EXC_LENGTH, period, amplitude, amplitude / 20 + 1); else any_signal(exc_buffer, EXC_LENGTH, amplitude);
    impulse_response(h, l_subfr, 16384);
    int start = EXC_HISTORY + (next_random() & 1 ? 0 : L_SUBFR);
    for (int i = 0; i < l_subfr; i++) xn[i] = (Word16)(exc_buffer[start + i] / (2 + next_random() % 3) + random_range(-40, 40));
    if (next_random() % 8 == 0) any_signal(xn, l_subfr, 4095);
}

static void case_norm_corr(void)
{
    Word16 exc_buffer[EXC_LENGTH], h[320], xn[320], ncorr[400], l_subfr = (Word16)(next_random() % 3 ? L_SUBFR : (next_random() & 1 ? 128 : 160));
    Word16 t_min = (Word16)random_range(PIT_MIN_DOUBLEEXTEND - 4, PIT_MAX - 20), t_max = (Word16)(t_min + random_range(0, 23));
    closed_loop_signals(exc_buffer, h, xn, l_subfr, random_range(20, 230));
    memset(ncorr, 0, sizeof(ncorr));
    put16("exc", exc_buffer, EXC_LENGTH); put16("h", h, l_subfr); put16("xn", xn, l_subfr); put1("t_min", t_min); put1("t_max", t_max); put1("l_subfr", l_subfr);
    norm_corr_fx(exc_buffer + EXC_HISTORY, xn, h, t_min, t_max, ncorr, l_subfr);
    arrow(); put16("ncorr", ncorr + t_min, t_max - t_min + 1); end_line();
}

/* (t0_fr2, t0_fr1, limit_flag, l_frame, pit_min) as the call sites combine them. */
typedef struct { Word16 fr2, fr1, limit_flag, l_frame; } FR4Mode;

static void case_pitch_fr4(void)
{
    static const FR4Mode modes[] = {
        {PIT_MIN, PIT_FR1_8b, 0, L_FRAME}, {PIT_FR2_9b, PIT_FR1_9b, 0, L_FRAME}, {PIT_MIN_EXTEND, PIT_FR1_EXTEND_8b, 1, L_FRAME},
        {PIT_FR2_EXTEND_9b, PIT_FR1_EXTEND_9b, 1, L_FRAME}, {PIT_MAX, PIT_MAX, 0, L_FRAME}, {PIT_MAX, PIT_MAX, 1, L_FRAME}, {PIT_MAX, PIT_MAX, 2, L_FRAME},
        {PIT_FR2_DOUBLEEXTEND_9b, PIT_FR1_DOUBLEEXTEND_9b, 2, L_FRAME}, {PIT16k_FR2_EXTEND_9b, PIT16k_FR1_EXTEND_9b, 1, L_FRAME16k},
        {PIT16k_FR2_EXTEND_10b, PIT16k_MAX, 1, L_FRAME16k}, {PIT16k_FR2_TC0_2SUBFR, 2 * L_SUBFR, 1, L_FRAME16k}, {PIT_MIN, L_SUBFR, 0, L_FRAME},
        {PIT16k_MIN, L_SUBFR, 0, L_FRAME16k}};
    const FR4Mode *mode = &modes[next_random() % (sizeof(modes) / sizeof(modes[0]))];
    Word16 exc_buffer[EXC_LENGTH], h[320], xn[320], l_subfr = (Word16)(next_random() % 3 ? L_SUBFR : (mode->l_frame == L_FRAME ? 128 : 160));
    Word16 pit_floor = mode->limit_flag == 0 ? (mode->l_frame == L_FRAME ? PIT_MIN : PIT16k_MIN) : (mode->limit_flag == 2 ? PIT_MIN_DOUBLEEXTEND : (mode->l_frame == L_FRAME ? PIT_MIN_EXTEND : PIT16k_MIN_EXTEND));
    Word16 pit_ceiling = mode->l_frame == L_FRAME ? PIT_MAX : PIT16k_MAX;
    Word16 t0_min = (Word16)random_range(pit_floor, pit_ceiling - 3), t0_max = (Word16)(t0_min + random_range(0, 15)), pit_frac = 7;
    Word16 i_subfr = (Word16)(next_random() % 3 ? 0 : 64 * random_range(1, 3));
    if (t0_max > pit_ceiling) t0_max = pit_ceiling;
    closed_loop_signals(exc_buffer, h, xn, l_subfr, random_range(20, 230));
    put16("exc", exc_buffer, EXC_LENGTH); put16("h", h, l_subfr); put16("xn", xn, l_subfr);
    put1("t0_min", t0_min); put1("t0_max", t0_max); put1("i_subfr", i_subfr); put1("limit_flag", mode->limit_flag); put1("t0_fr2", mode->fr2);
    put1("t0_fr1", mode->fr1); put1("l_frame", mode->l_frame); put1("l_subfr", l_subfr);
    Word16 t0 = pitch_fr4_fx(exc_buffer + EXC_HISTORY, xn, h, t0_min, t0_max, &pit_frac, i_subfr, mode->limit_flag, mode->fr2, mode->fr1, mode->l_frame, l_subfr);
    arrow(); put1("t0", t0); put1("pit_frac", pit_frac); end_line();
}

static void case_pit_q_enc(int sixteen_k)
{
    static const Word16 bits_set[] = {4, 5, 6, 8, 9, 10};
    Encoder_State_fx *st = new_state();
    Word16 opt_amr_wb = (Word16)(!sixteen_k && (next_random() & 1)), n_bits = bits_set[next_random() % 6], delta = (Word16)(next_random() & 1 ? 4 : 8);
    Word16 pit_flag = (Word16)(next_random() & 1 ? 0 : 64 * random_range(1, 3)), limit_flag = (Word16)(opt_amr_wb ? 0 : random_range(0, 2));
    Word16 lowest = sixteen_k ? PIT16k_MIN_EXTEND : (limit_flag == 0 ? PIT_MIN : (limit_flag == 1 ? PIT_MIN_EXTEND : PIT_MIN_DOUBLEEXTEND));
    Word16 t0 = (Word16)random_range(lowest, sixteen_k ? PIT16k_MAX : PIT_MAX), t0_frac = (Word16)random_range(0, 3);
    Word16 t0_min = (Word16)random_range(lowest, t0), t0_max = (Word16)(t0_min + 15);
    if (sixteen_k) { static const Word16 sixteen[] = {6, 9, 10}; n_bits = sixteen[next_random() % 3]; if (n_bits == 6) t0_min = (Word16)(t0 - random_range(0, 15)); }
    if (!sixteen_k && (n_bits == 4 || n_bits == 5 || n_bits == 6)) t0_min = (Word16)(t0 - random_range(0, 15));
    if (t0_min < 1) t0_min = 1;
    prefill_list(st);
    put1("opt_amr_wb", opt_amr_wb); put1("n_bits", n_bits); put1("delta", delta); put1("pit_flag", pit_flag); put1("limit_flag", limit_flag);
    put1("t0", t0); put1("t0_frac", t0_frac); put1("t0_min", t0_min); put1("t0_max", t0_max); read_list_inputs(st);
    if (sixteen_k) pit16k_Q_enc_fx(st, n_bits, limit_flag, t0, t0_frac, &t0_min, &t0_max);
    else pit_Q_enc_fx(st, opt_amr_wb, n_bits, delta, pit_flag, limit_flag, t0, t0_frac, &t0_min, &t0_max);
    arrow(); put1("t0_min", t0_min); put1("t0_max", t0_max); put_list(st); end_line();
    free(st);
}

static void case_pit_encode(void)
{
    Encoder_State_fx *st = new_state();
    Word16 exc_buffer[EXC_LENGTH], h1[320], xn[320], t_op[2], limit_flag, i_subfr = (Word16)(64 * random_range(0, 3));
    Word16 opt_amr_wb = (Word16)(next_random() % 3 != 0), l_frame = L_FRAME, coder_type = -1, l_subfr = L_SUBFR;
    Word32 core_brate = amr_wb_rate();
    if (!opt_amr_wb) {
        static const Word16 types[] = {AUDIO, VOICED, GENERIC, GENERIC, INACTIVE, TRANSITION};
        coder_type = types[next_random() % 6];
        core_brate = acelp_rate();
        l_frame = (Word16)(next_random() & 1 ? L_FRAME : L_FRAME16k);
        if (coder_type == VOICED) l_frame = L_FRAME;
        /* AUDIO codes two subframes of half the frame each; every other call has four of L_SUBFR */
        if (coder_type == AUDIO && next_random() & 1) { l_subfr = (Word16)(l_frame / 2); i_subfr = (Word16)(l_subfr * random_range(0, 1)); }
        /* only combinations the bit allocation tables define */
        long index = l_frame == L_FRAME ? BIT_ALLOC_IDX_fx(core_brate, coder_type, i_subfr, 0) : BIT_ALLOC_IDX_16KHZ_fx(core_brate, coder_type, i_subfr, 0);
        long size = l_frame == L_FRAME ? 400 : 385;
        if (coder_type != AUDIO && (index < 0 || index >= size)) { free(st); case_pit_encode(); return; }
    }
    limit_flag = (Word16)random_range(0, 2);
    t_op[0] = (Word16)random_range(PIT_MIN_DOUBLEEXTEND, l_frame == L_FRAME ? PIT_MAX : PIT16k_MAX);
    t_op[1] = (Word16)random_range(PIT_MIN_DOUBLEEXTEND, l_frame == L_FRAME ? PIT_MAX : PIT16k_MAX);
    Word16 t0 = (Word16)random_range(PIT_MIN, PIT_MAX), t0_frac = (Word16)random_range(0, 3);
    Word16 t0_min = (Word16)(t0 - random_range(0, 8)), t0_max = (Word16)(t0_min + 15);
    if (t0_min < PIT_MIN_DOUBLEEXTEND) { t0_min = PIT_MIN_DOUBLEEXTEND; t0_max = (Word16)(t0_min + 15); }
    if (t0_max > PIT_MAX) { t0_max = PIT_MAX; t0_min = (Word16)(t0_max - 15); }
    closed_loop_signals(exc_buffer, h1, xn, l_subfr, random_range(20, 230));
    prefill_list(st);
    put1("core_brate", core_brate); put1("opt_amr_wb", opt_amr_wb); put1("l_frame", l_frame); put1("coder_type", coder_type); put1("limit_flag", limit_flag);
    put1("i_subfr", i_subfr); put1("l_subfr", l_subfr); put16("exc", exc_buffer, EXC_LENGTH); put16("t_op", t_op, 2); put1("t0_min", t0_min); put1("t0_max", t0_max);
    put1("t0", t0); put1("t0_frac", t0_frac); put16("h1", h1, l_subfr); put16("xn", xn, l_subfr); read_list_inputs(st);
    Word16 pitch = pit_encode_fx(st, core_brate, opt_amr_wb, l_frame, coder_type, &limit_flag, i_subfr, exc_buffer + EXC_HISTORY, l_subfr, t_op, &t0_min, &t0_max, &t0, &t0_frac, h1, xn);
    arrow(); put1("pitch", pitch); put1("limit_flag", limit_flag); put1("t0_min", t0_min); put1("t0_max", t0_max); put1("t0", t0); put1("t0_frac", t0_frac); put_list(st); end_line();
    free(st);
}

static void case_constants(void)
{
    put1("dummy", 0); arrow(); put1("ind_pitch", IND_PITCH); end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        const char *f = argv[2];
        if (!strcmp(f, "find_mult")) case_find_mult();
        else if (!strcmp(f, "pitch_neighbour")) case_pitch_neighbour();
        else if (!strcmp(f, "pitch_coherence")) case_pitch_coherence();
        else if (!strcmp(f, "lp_decim2_copy")) case_lp_decim2_copy();
        else if (!strcmp(f, "dot_product12_ol")) case_dot_product12_ol(0);
        else if (!strcmp(f, "dot_product12_ol_back")) case_dot_product12_ol(1);
        else if (!strcmp(f, "pitch_ol")) case_pitch_ol();
        else if (!strcmp(f, "find_wsp")) case_find_wsp();
        else if (!strcmp(f, "correlation_shift")) case_correlation_shift();
        else if (!strcmp(f, "scale_wsp")) case_scale_wsp();
        else if (!strcmp(f, "preemph_scaled")) case_preemph_scaled();
        else if (!strcmp(f, "scale_mem_pre_proc")) case_scale_mem_pre_proc();
        else if (!strcmp(f, "scale_mem_enc")) case_scale_mem_enc();
        else if (!strcmp(f, "gp_clip")) case_gp_clip();
        else if (!strcmp(f, "gp_clip_test_isf")) case_gp_clip_test_isf();
        else if (!strcmp(f, "gp_clip_test_gain_pit")) case_gp_clip_test_gain_pit();
        else if (!strcmp(f, "corr_xy1")) case_corr_xy1();
        else if (!strcmp(f, "lp_filt_exc_enc")) case_lp_filt_exc_enc();
        else if (!strcmp(f, "abs_pit_enc")) case_abs_pit_enc();
        else if (!strcmp(f, "delta_pit_enc")) case_delta_pit_enc();
        else if (!strcmp(f, "norm_corr")) case_norm_corr();
        else if (!strcmp(f, "pitch_fr4")) case_pitch_fr4();
        else if (!strcmp(f, "pit_q_enc")) case_pit_q_enc(0);
        else if (!strcmp(f, "pit16k_q_enc")) case_pit_q_enc(1);
        else if (!strcmp(f, "pit_encode")) case_pit_encode();
        else if (!strcmp(f, "constants")) case_constants();
        else { fprintf(stderr, "unknown function %s\n", f); return 2; }
    }
    return 0;
}
