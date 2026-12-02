/* Function-level oracle for the HQ high rate encoder: lib_enc/hq_hr_enc_fx.c, hq_classifier_enc_fx.c,
 * hvq_enc_fx.c, peak_vq_enc_fx.c, normalizecoefs_fx.c, noise_adjust_fx.c, hq_env_enc_fx.c
 * (diff_envelope_coding_fx), diffcod_fx.c, reordernorm_fx.c, swb_bwe_enc_fx.c (HQ generic, _32),
 * lib_com/hq_tools_fx.c (calc_nor_delta_hf_fx), swb_bwe_com_fx.c (calc_norm_envelop_fx_32),
 * tools_fx.c (w_vquant_fx), and hq_core_enc_fx.c for the high rate core.
 *
 *   corpus delta_hf COUNT SEED       calc_nor_delta_hf_fx
 *   corpus norm_envelop COUNT SEED   calc_norm_envelop_fx_32
 *   corpus w_vquant COUNT SEED       w_vquant_fx
 *   corpus diffcod COUNT SEED        diffcod_fx
 *   corpus diff_env COUNT SEED       diff_envelope_coding_fx (and reordernorm_fx)
 *   corpus reorder COUNT SEED        reordernorm_fx
 *   corpus normalize COUNT SEED      normalizecoefs_fx
 *   corpus noise_adjust COUNT SEED   noise_adjust_fx
 *   corpus classifier COUNT SEED     hq_classifier_enc_fx
 *   corpus hvq_classifier COUNT SEED hvq_classifier_fx
 *   corpus quant_lc COUNT SEED       quant_lc
 *   corpus sparse_pos COUNT SEED     sparse_code_pos_fx
 *   corpus code_pos COUNT SEED       hvq_code_pos_fx
 *   corpus quant_peaks COUNT SEED    quant_peaks_fx
 *   corpus peak_vq COUNT SEED        peak_vq_enc_fx
 *   corpus hvq_enc COUNT SEED        hvq_enc_fx
 *   corpus norm_spec COUNT SEED      get_normalize_spec_fx_32
 *   corpus tonality COUNT SEED       calculate_tonality_fx_32
 *   corpus energy_control COUNT SEED energy_control_fx_32
 *   corpus hq_class COUNT SEED       decision_hq_generic_class_fx_32
 *   corpus msvq2 COUNT SEED          msvq_interpol_2_fx
 *   corpus generic COUNT SEED        hq_generic_encoding_fx
 *   corpus hr COUNT SEED             hq_hr_enc_fx
 *   corpus core COUNT SEED           hq_core_enc_fx for the HQ high rate core
 *
 * The spectra are drawn the way the encoder produces them: a noise floor of a random level with,
 * for the harmonic styles, peaks at a regular spacing, so that the classifier reaches every class.
 */
#include "enc_hq_common.h"
#include <unistd.h>
#include "../../c-code/lib_enc/swb_bwe_enc_fx.c"
#include "../../c-code/lib_enc/hvq_enc_fx.c"
#include "../../c-code/lib_enc/peak_vq_enc_fx.c"
#include "../../c-code/lib_enc/hq_hr_enc_fx.c"
#include "../../c-code/lib_enc/hq_core_enc_fx.c"

/* ------------------------------------------------------------------------------------------ */
/* spectra                                                                                    */
/* ------------------------------------------------------------------------------------------ */

static const int rates_hr[] = {16400, 24400, 32000, 48000, 64000, 96000, 128000};

/* A spectrum of n bins (Q12): a noise floor and, for the harmonic styles, peaks at a regular spacing. */
static void gen_spectrum(Word32 *x, int n, int style)
{
    static const int levels[] = {30, 300, 3000, 30000, 300000, 3000000};
    int level = levels[random_range(0, 5)];
    int spacing = random_range(5, 24), offset = random_range(0, spacing - 1);
    int peak_mul = random_range(6, 60);
    int tilt = random_range(0, 3) == 0;
    for (int i = 0; i < n; i++) {
        int amp = level;
        if (tilt) amp = (int)((long long)level * (n - i) / n) + 1;
        x[i] = random_range(-amp, amp);
    }
    if (style >= 1) {
        for (int i = offset; i < n; i += spacing) {
            long long amp = (long long)level * peak_mul;
            if (amp > 200000000LL) amp = 200000000LL;
            int sign = (next_random() & 1) ? 1 : -1;
            x[i] = (Word32)(sign * amp);
            if (style == 1 && i > 0 && i + 1 < n) {
                x[i - 1] = random_range(-(int)(amp / 5), (int)(amp / 5));
                x[i + 1] = random_range(-(int)(amp / 5), (int)(amp / 5));
            }
        }
    }
    if (random_range(0, 15) == 0) {
        int from = random_range(0, n - 1), to = random_range(from, n - 1);
        for (int i = from; i <= to; i++) x[i] = 0;
    }
}

/* HQ high rate is used above 16.4 kbit/s for WB and SWB, and from 16.4 kbit/s for FB. */
static int pick_rate(int length)
{
    int rate = rates_hr[random_range(0, 6)];
    if (random_range(0, 1)) rate = random_range(0, 1) ? 24400 : 32000;
    if (rate == 16400 && length != 960) rate = 24400;
    return rate;
}

static int pick_length(void) { static const int l[] = {320, 640, 960}; return l[random_range(0, 2)]; }
static int bwidth_of(int length) { return length == 320 ? WB : length == 640 ? SWB : FB; }

/* The state fields the HQ coders read, random. */
static void random_hq_state(Encoder_State_fx *st, int length, int rate)
{
    st->core_brate_fx = rate; st->total_brate_fx = rate;
    st->bwidth_fx = (Word16)bwidth_of(length);
    st->last_bwidth_fx = (Word16)(random_range(0, 9) ? st->bwidth_fx : random_range(0, 3));
    st->last_core_fx = (Word16)(random_range(0, 7) ? HQ_CORE : (random_range(0, 1) ? ACELP_CORE : AMR_WB_CORE));
    st->mode_count_fx = (Word16)random_range(0, 8); st->mode_count1_fx = (Word16)random_range(0, 8);
    st->prev_Npeaks_fx = (Word16)(random_range(0, 2) ? random_range(0, 20) : 0);
    int top = rate == 24400 ? 224 : 320;
    for (int i = 0; i < HVQ_MAX_PEAKS; i++) st->prev_peaks_fx[i] = (Word16)random_range(2, top - 3);
    st->hvq_hangover_fx = (Word16)random_range(-1, 2);
    st->hq_generic_speech_class_fx = (Word16)random_range(0, 1);
    st->prev_frm_hfe2_fx = (Word16)random_range(0, 3) ? 0 : random_range(0, 200);
    st->prev_stab_hfe2_fx = (Word16)random_range(0, 3) ? 0 : random_range(0, 30);
    st->prev_L_swb_norm1_fx = (Word16)random_range(8, 40);
    st->prev_hqswb_clas_fx = (Word16)random_range(0, 5);
    st->extl_fx = (Word16)(length == 320 ? WB_BWE : SWB_BWE);
}

static void put_class_state(const Encoder_State_fx *st)
{
    put1("mode_count", st->mode_count_fx); put1("mode_count1", st->mode_count1_fx);
    put1("prev_npeaks", st->prev_Npeaks_fx); put16("prev_peaks", st->prev_peaks_fx, HVQ_MAX_PEAKS);
    put1("hvq_hangover", st->hvq_hangover_fx); put1("prev_hqswb_clas", st->prev_hqswb_clas_fx);
    put1("prev_frm_hfe2", st->prev_frm_hfe2_fx); put1("prev_stab_hfe2", st->prev_stab_hfe2_fx);
    put1("prev_l_swb_norm1", st->prev_L_swb_norm1_fx);
}

static void put_class_state_in(const Encoder_State_fx *st)
{
    put1("rate", st->core_brate_fx); put1("total_rate", st->total_brate_fx);
    put1("bwidth", st->bwidth_fx); put1("last_bwidth", st->last_bwidth_fx); put1("last_core", st->last_core_fx);
    put1("speech_class", st->hq_generic_speech_class_fx); put1("extl", st->extl_fx);
    put_class_state(st);
}

/* ------------------------------------------------------------------------------------------ */
/* small functions                                                                            */
/* ------------------------------------------------------------------------------------------ */

static void random_walk_norms(Word16 *y, int n)
{
    int v = random_range(0, 39);
    for (int i = 0; i < n; i++) {
        v += random_range(0, 3) ? random_range(-3, 3) : random_range(-25, 25);
        if (v < 0) v = 0;
        if (v > 39) v = 39;
        y[i] = (Word16)v;
    }
}

static void case_diffcod(void)
{
    Word16 y[NB_SFM], difidx[NB_SFM];
    int n = random_range(1, 44);
    random_walk_norms(y, n);
    memset(difidx, 0, sizeof(difidx));
    put1("n", n); put16("y", y, n);
    diffcod_fx((Word16)n, y, difidx);
    arrow();
    put16("out_y", y, n); put16("difidx", difidx, n > 1 ? n - 1 : 0);
    end_line();
}

static void case_diff_env(void)
{
    Word16 ynrm[NB_SFM], normqlg2[NB_SFM], difidx[NB_SFM];
    static const int env_counts[] = {44, 32, 16};
    int transient = random_range(0, 1);
    int num_env = transient ? env_counts[random_range(0, 2)] : random_range(2, 44);
    int start = transient ? 0 : random_range(0, 44 - num_env);
    random_walk_norms(ynrm, NB_SFM);
    for (int i = 0; i < NB_SFM; i++) normqlg2[i] = dicnlg2[ynrm[i]];
    memset(difidx, 0, sizeof(difidx));
    put1("transient", transient); put1("num_env_bands", num_env); put1("start_norm", start);
    put16("ynrm", ynrm, NB_SFM); put16("normqlg2", normqlg2, NB_SFM);
    diff_envelope_coding_fx((Word16)transient, (Word16)num_env, (Word16)start, ynrm, normqlg2, difidx);
    arrow();
    put16("out_ynrm", ynrm, NB_SFM); put16("out_normqlg2", normqlg2, NB_SFM); put16("difidx", difidx, num_env);
    end_line();
}

static void case_reorder(void)
{
    Word16 ynrm[NB_SFM], normqlg2[NB_SFM], idxbuf[NB_SFM], normbuf[NB_SFM];
    static const int counts[] = {44, 32, 16, 20, 10};
    int nb_sfm = counts[random_range(0, 4)];
    random_walk_norms(ynrm, NB_SFM);
    for (int i = 0; i < NB_SFM; i++) normqlg2[i] = dicnlg2[ynrm[i]];
    memset(idxbuf, 0, sizeof(idxbuf)); memset(normbuf, 0, sizeof(normbuf));
    put1("nb_sfm", nb_sfm); put16("ynrm", ynrm, NB_SFM); put16("normqlg2", normqlg2, NB_SFM);
    reordernorm_fx(ynrm, normqlg2, idxbuf, normbuf, (Word16)nb_sfm);
    arrow();
    put16("idxbuf", idxbuf, nb_sfm); put16("normbuf", normbuf, nb_sfm);
    end_line();
}

static void case_normalize(void)
{
    Word32 coefs[640];
    Word16 ynrm[NB_SFM], start[NB_SFM], end[NB_SFM], out[640];
    int bands = random_range(1, 12), pos = 0;
    for (int b = 0; b < bands; b++) {
        int size = 8 * random_range(1, 6);
        start[b] = (Word16)pos; end[b] = (Word16)(pos + size); pos += size;
        ynrm[b] = (Word16)random_range(0, 39);
    }
    gen_spectrum(coefs, pos, random_range(0, 1));
    for (int i = 0; i < pos; i++) if (random_range(0, 40) == 0) coefs[i] = (random_range(0, 1) ? 1 : -1) * random_range(1 << 26, 1 << 30);
    memset(out, 0, sizeof(out));
    put1("bands", bands); put16("ynrm", ynrm, bands); put16("start", start, bands); put16("end", end, bands);
    put32("coefs", coefs, pos);
    normalizecoefs_fx(coefs, ynrm, (Word16)bands, start, end, out);
    arrow();
    put32("out_coefs", coefs, pos); put16("out", out, pos);
    end_line();
}

static void case_noise_adjust(void)
{
    Word16 coefs[640], bitalloc[NB_SFM], start[NB_SFM], end[NB_SFM];
    int bands = random_range(1, 12), pos = 0;
    int qx = random_range(0, 1) ? 12 : random_range(8, 15);
    for (int b = 0; b < bands; b++) {
        int size = 8 * random_range(1, 6);
        start[b] = (Word16)pos; end[b] = (Word16)(pos + size); pos += size;
        bitalloc[b] = (Word16)(random_range(0, 2) ? 0 : random_range(8, 400));
    }
    for (int i = 0; i < pos; i++) coefs[i] = (Word16)(random_range(0, 3) == 0 ? 0 : random_range(-1, 1) * random_range(1, 32767) / random_range(1, 64));
    int core_sfm = random_range(0, bands - 1);
    put1("qx", qx); put1("core_sfm", core_sfm); put1("bands", bands);
    put16("coefs", coefs, pos); put16("bitalloc", bitalloc, bands); put16("start", start, bands); put16("end", end, bands);
    int index = noise_adjust_fx(coefs, (Word16)qx, bitalloc, start, end, (Word16)core_sfm);
    arrow();
    put1("index", index);
    end_line();
}

static void case_w_vquant(void)
{
    Word16 x[4], weights[4], xq[4] = {0, 0, 0, 0}, qx = (Word16)random_range(6, 15);
    int which = random_range(0, 2);
    const Word16 *cb = which == 0 ? hvq_class_c_fx : hvq_peak_cb_fx;
    int cbsize = which == 0 ? HVQ_NUM_CLASS : random_range(1, 256);
    int rev = random_range(0, 1), want_xq = random_range(0, 3) != 0;
    for (int i = 0; i < 4; i++) { x[i] = (Word16)random_range(-1 << 12, 1 << 12); weights[i] = (Word16)random_range(0, 3) ? 1 : 0; }
    put1("qx", qx); put1("cbsize", cbsize); put1("which", which); put1("rev", rev); put1("want_xq", want_xq);
    put16("x", x, 4); put16("weights", weights, 4);
    int index = w_vquant_fx(x, qx, weights, want_xq ? xq : 0, cb, (Word16)cbsize, (Word16)rev);
    arrow();
    put1("index", index); put16("xq", xq, 4);
    end_line();
}

static void case_delta_hf(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 t_audio[L_FRAME48k];
    Word16 ynrm[NB_SFM], normqlg2[NB_SFM], rsub[NB_SFM];
    Word16 num_sfm, nb_sfm, start_norm, num_env, numnrmibits, offset = 0;
    const Word16 *sfmsize, *sfm_start, *sfm_end;
    int fb = random_range(0, 1), rate = random_range(0, 1) ? 24400 : 32000;
    int length = fb ? 960 : 640;
    hq_configure_fx((Word16)length, fb ? HQ_GEN_FB : HQ_GEN_SWB, rate, &num_sfm, &nb_sfm, &start_norm, &num_env, &numnrmibits, &offset,
                    &sfmsize, &sfm_start, &sfm_end);
    gen_spectrum(t_audio, length, random_range(0, 2));
    calc_norm_fx(t_audio, 12, ynrm, normqlg2, start_norm, num_env, sfmsize, sfm_start);
    for (int i = 0; i < NB_SFM; i++) {
        int v = ynrm[i];
        if (i >= num_env) {
            v += random_range(0, 2) ? random_range(-4, 4) : random_range(-30, 30);
            if (v < 0) v = 0;
            if (v > 39) v = 39;
        }
        ynrm[i] = (Word16)v;
        rsub[i] = (Word16)(random_range(0, 2) ? random_range(8, 300) : 0);
    }
    int core_sfm = random_range(num_env - 3, nb_sfm);
    put1("length", length); put1("rate", rate); put1("fb", fb); put1("core_sfm", core_sfm);
    put32("t_audio", t_audio, length); put16("ynrm", ynrm, NB_SFM); put16("rsub", rsub, NB_SFM);
    Word16 ret = calc_nor_delta_hf_fx(st, t_audio, ynrm, rsub, num_env, nb_sfm, sfmsize, sfm_start, (Word16)core_sfm);
    arrow();
    put1("ret", ret); put16("out_ynrm", ynrm, NB_SFM); put16("out_rsub", rsub, NB_SFM);
    put_indices(st);
    end_line();
    free(st);
}

static void case_norm_envelop(void)
{
    Word32 signal[L_FRAME32k], envelope[L_FRAME32k];
    static const int offsets[] = {0, 80, 144};
    int offset = offsets[random_range(0, 2)];
    int frq_end = random_range(0, 1) ? 560 + offset : 640;
    if (frq_end > 640) frq_end = 640;
    int l_swb_norm = random_range(0, 3) ? random_range(8, 40) : random_range(1, 80);
    int flength = frq_end - offset;
    memset(envelope, 0, sizeof(envelope));
    gen_spectrum(signal, 640, random_range(0, 1));
    for (int i = 0; i < 640; i++) if (random_range(0, 200) == 0) signal[i] = (Word32)0x80000000;
    put1("offset", offset); put1("frq_end", frq_end); put1("l_swb_norm", l_swb_norm); put32("signal", signal, 640);
    calc_norm_envelop_fx_32(signal, envelope, (Word16)l_swb_norm, (Word16)flength, (Word16)offset);
    arrow();
    put32("envelope", envelope, 640);
    end_line();
}

/* ------------------------------------------------------------------------------------------ */
/* classifiers                                                                                */
/* ------------------------------------------------------------------------------------------ */

static void case_classifier(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 coefs[L_FRAME48k], pe_gains[HVQ_NF_GROUPS], nf_gains[HVQ_NF_GROUPS];
    Word16 peaks[HVQ_MAX_PEAKS], npeaks = 0, hqswb_clas = 0;
    int length = pick_length(), transient = random_range(0, 5) == 0;
    int rate = pick_rate(length);
    random_hq_state(st, length, rate);
    memset(coefs, 0, sizeof(coefs));
    gen_spectrum(coefs, length, random_range(0, 2) ? 1 : 0);
    memset(pe_gains, 0, sizeof(pe_gains)); memset(nf_gains, 0, sizeof(nf_gains)); memset(peaks, 0, sizeof(peaks));
    put1("length", length); put1("transient", transient); put_class_state_in(st); put32("coefs", coefs, 640);
    Word16 bits = hq_classifier_enc_fx(st, (Word16)length, coefs, (Word16)transient, &npeaks, peaks, pe_gains, nf_gains, &hqswb_clas);
    arrow();
    put1("bits", bits); put1("class", hqswb_clas); put1("npeaks", npeaks); put16("peaks", peaks, HVQ_MAX_PEAKS);
    put32("pe_gains", pe_gains, HVQ_NF_GROUPS); put32("nf_gains", nf_gains, HVQ_NF_GROUPS);
    put_class_state(st); put_indices(st);
    end_line();
    free(st);
}

static void case_hvq_classifier(void)
{
    Word32 coefs[L_FRAME32k], pe_gains[HVQ_NF_GROUPS], nf_gains[HVQ_NF_GROUPS];
    Word16 peaks[HVQ_MAX_PEAKS], prev_peaks[HVQ_MAX_PEAKS], prev_npeaks, npeaks = 0, hqswb_clas, hangover;
    int rate = random_range(0, 1) ? 24400 : 32000, last_core = random_range(0, 7) ? HQ_CORE : (random_range(0, 1) ? ACELP_CORE : AMR_WB_CORE);
    int top = rate == 24400 ? 224 : 320;
    gen_spectrum(coefs, 640, random_range(0, 3) ? 1 : 0);
    prev_npeaks = (Word16)(random_range(0, 2) ? random_range(0, 20) : 0);
    for (int i = 0; i < HVQ_MAX_PEAKS; i++) prev_peaks[i] = (Word16)random_range(2, top - 3);
    hangover = (Word16)random_range(-1, 2);
    hqswb_clas = (Word16)(random_range(0, 5) ? HQ_HARMONIC : random_range(0, 3));
    memset(pe_gains, 0, sizeof(pe_gains)); memset(nf_gains, 0, sizeof(nf_gains)); memset(peaks, 0, sizeof(peaks));
    put1("rate", rate); put1("last_core", last_core); put1("prev_npeaks", prev_npeaks); put16("prev_peaks", prev_peaks, HVQ_MAX_PEAKS);
    put1("hangover", hangover); put1("class", hqswb_clas); put32("coefs", coefs, 640);
    hvq_classifier_fx(coefs, &prev_npeaks, prev_peaks, &hqswb_clas, &npeaks, peaks, rate, (Word16)last_core, nf_gains, &hangover, pe_gains);
    arrow();
    put1("out_prev_npeaks", prev_npeaks); put16("out_prev_peaks", prev_peaks, HVQ_MAX_PEAKS); put1("out_hangover", hangover);
    put1("out_class", hqswb_clas); put1("npeaks", npeaks); put16("peaks", peaks, HVQ_MAX_PEAKS);
    put32("pe_gains", pe_gains, HVQ_NF_GROUPS); put32("nf_gains", nf_gains, HVQ_NF_GROUPS);
    end_line();
}

/* ------------------------------------------------------------------------------------------ */
/* harmonic VQ                                                                                */
/* ------------------------------------------------------------------------------------------ */

/* A spectrum the classifier takes for harmonic VQ, with the peaks and gains it found; false when
 * none came out after many tries. */
static int make_hvq_input(Word32 *coefs, int rate, Word16 *peaks, Word16 *npeaks, Word32 *pe_gains, Word32 *nf_gains)
{
    for (int attempt = 0; attempt < 400; attempt++) {
        Word16 prev_peaks[HVQ_MAX_PEAKS] = {0}, prev_npeaks = 0, hangover = 0, clas = HQ_HARMONIC;
        gen_spectrum(coefs, 960, 1);
        memset(pe_gains, 0, HVQ_NF_GROUPS * sizeof(Word32)); memset(nf_gains, 0, HVQ_NF_GROUPS * sizeof(Word32));
        memset(peaks, 0, (HVQ_MAX_PEAKS) * sizeof(Word16));
        *npeaks = 0;
        hvq_classifier_fx(coefs, &prev_npeaks, prev_peaks, &clas, npeaks, peaks, rate, HQ_CORE, nf_gains, &hangover, pe_gains);
        if (clas == HQ_HVQ) return 1;
    }
    return 0;
}

static void case_quant_lc(void)
{
    static const int edges[] = {0, 1637, 1638, 1639, 4914, 4915, 4916, 8191, 8192, 8193, 32767, -1, -32768};
    Word16 x = (Word16)(random_range(0, 3) ? random_range(0, 12000) : random16()), qx = -1;
    if (random_range(0, 2) == 0) x = (Word16)edges[random_range(0, 12)];
    put1("x", x);
    Word16 index = quant_lc(x, &qx);
    arrow();
    put1("index", index); put1("qx", qx);
    end_line();
}

static void case_sparse_pos(void)
{
    Word16 inp[320], result[256];
    int length = random_range(0, 1) ? 224 : 320;
    int peaks = random_range(1, 23);
    memset(inp, 0, sizeof(inp)); memset(result, 0, sizeof(result));
    for (int p = 0; p < peaks; p++) inp[random_range(0, length - 1)] = 1;
    put1("length", length); put16("inp", inp, length);
    Word16 bits = sparse_code_pos_fx(inp, (Word16)length, result);
    arrow();
    put1("bits", bits); put16("result", result, bits);
    end_line();
}

static void case_code_pos(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word16 inp[320];
    int length = random_range(0, 1) ? 224 : 320;
    int num_peaks = random_range(2, 23), placed = 0, pos = random_range(2, 12);
    int dense = random_range(0, 1);
    memset(inp, 0, sizeof(inp));
    /* peaks at least 3 bins apart, as the classifier leaves them */
    while (placed < num_peaks && pos < length - 3) {
        inp[pos] = (Word16)(random_range(0, 1) ? 1 : -1);
        placed++;
        pos += dense ? random_range(3, 5) : random_range(3, 60);
    }
    num_peaks = placed;
    put1("length", length); put1("num_peaks", num_peaks); put16("inp", inp, length);
    Word16 bits = hvq_code_pos_fx(st, inp, (Word16)length, (Word16)num_peaks);
    arrow();
    put1("bits", bits); put_indices(st);
    end_line();
    free(st);
}

static void case_quant_peaks(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 vect_in[8], vect_out[8], peak_gain[3];
    Word16 vq_idx = 0;
    int rate = random_range(0, 1) ? 24400 : 32000;
    /* the classifier takes HVQ for more than HVQ_MIN_PEAKS peaks */
    int npeaks = random_range(HVQ_MIN_PEAKS + 1, rate == 24400 ? HVQ_MAX_PEAKS_24k : HVQ_MAX_PEAKS_32k);
    int overlap = random_range(0, 1) ? 0 : random_range(1, 4);
    int level = random_range(100, 4000000);
    int pg = random_range(0, 2) == 0 ? 0 : 1; /* index of the peak in peak_gain[] */
    for (int i = 0; i < 3; i++) peak_gain[i] = (random_range(0, 1) ? 1 : -1) * random_range(level / 2, level);
    /* the neighbours of a peak stay below its quantised gain, which the coder needs */
    for (int i = 0; i < 8; i++) vect_in[i] = random_range(-level / 4, level / 4);
    vect_in[2] = peak_gain[pg];
    for (int i = 0; i < 8; i++) vect_out[i] = (random_range(0, 2) == 0 && i < 2 && pg == 1) ? random_range(-level, level) : 0;
    put1("rate", rate); put1("npeaks", npeaks); put1("overlap", overlap); put1("pg", pg);
    put32("vect_in", vect_in, 8); put32("vect_out", vect_out, 8); put32("peak_gain", peak_gain, 3);
    quant_peaks_fx(st, vect_in, vect_out, &peak_gain[pg], &vq_idx, (Word16)overlap, rate, (Word16)npeaks);
    arrow();
    put1("vq_idx", vq_idx); put32("out_vect_out", vect_out, 8); put_indices(st);
    end_line();
    free(st);
}

static void random_ynrm_r(Word16 *ynrm, Word16 *R)
{
    random_walk_norms(ynrm, NB_SFM);
    for (int i = 0; i < NB_SFM; i++) R[i] = (Word16)(random_range(0, 3) ? random_range(0, 600) : 0);
}

static void case_peak_vq(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 coefs[L_FRAME48k], coefs_out[L_FRAME48k], pe_gains[HVQ_NF_GROUPS], nf_gains[HVQ_NF_GROUPS];
    Word16 peaks[HVQ_MAX_PEAKS], npeaks, ynrm[NB_SFM], R[NB_SFM];
    int rate = random_range(0, 1) ? 24400 : 32000;
    if (!make_hvq_input(coefs, rate, peaks, &npeaks, pe_gains, nf_gains)) { fprintf(stderr, "no HVQ input found\n"); exit(3); }
    if (npeaks > (rate == 24400 ? HVQ_MAX_PEAKS_24k : HVQ_MAX_PEAKS_32k)) npeaks = rate == 24400 ? HVQ_MAX_PEAKS_24k : HVQ_MAX_PEAKS_32k;
    st->bwidth_fx = (Word16)(random_range(0, 1) ? FB : SWB);
    random_ynrm_r(ynrm, R);
    int num_bits = rate == 24400 ? random_range(150, 420) : random_range(200, 560);
    memset(coefs_out, 0, sizeof(coefs_out));
    put1("rate", rate); put1("bwidth", st->bwidth_fx); put1("num_bits", num_bits); put1("npeaks", npeaks);
    put16("peaks", peaks, HVQ_MAX_PEAKS); put32("nf_gains", nf_gains, HVQ_NF_GROUPS); put16("ynrm", ynrm, NB_SFM); put16("r", R, NB_SFM);
    put32("coefs", coefs, 960);
    Word16 bits = peak_vq_enc_fx(st, coefs, coefs_out, rate, (Word16)num_bits, npeaks, ynrm, R, peaks, nf_gains);
    arrow();
    put1("bits", bits); put16("out_peaks", peaks, HVQ_MAX_PEAKS); put32("out_nf_gains", nf_gains, HVQ_NF_GROUPS); put16("out_r", R, NB_SFM);
    put32("coefs_out", coefs_out, 960); put_indices(st); put_rc(st);
    end_line();
    free(st);
}

static void case_hvq_enc(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 coefs[L_FRAME48k], coefs_out[L_FRAME48k], pe_gains[HVQ_NF_GROUPS], nf_gains[HVQ_NF_GROUPS];
    Word16 peaks[HVQ_MAX_PEAKS], npeaks, ynrm[NB_SFM], R[NB_SFM], noise_level[HVQ_BWE_NOISE_BANDS] = {0, 0};
    int rate = random_range(0, 1) ? 24400 : 32000;
    if (!make_hvq_input(coefs, rate, peaks, &npeaks, pe_gains, nf_gains)) { fprintf(stderr, "no HVQ input found\n"); exit(3); }
    if (npeaks > (rate == 24400 ? HVQ_MAX_PEAKS_24k : HVQ_MAX_PEAKS_32k)) npeaks = rate == 24400 ? HVQ_MAX_PEAKS_24k : HVQ_MAX_PEAKS_32k;
    st->bwidth_fx = (Word16)(random_range(0, 1) ? FB : SWB);
    random_ynrm_r(ynrm, R);
    int num_bits = rate == 24400 ? random_range(150, 420) : random_range(200, 560);
    memset(coefs_out, 0, sizeof(coefs_out));
    /* half the frames: noise floor gains scaled to cover the range of the limit on the low band noise level */
    if (random_range(0, 1)) for (int i = 0; i < HVQ_NF_GROUPS; i++) nf_gains[i] = (Word32)((long long)pe_gains[i] * random_range(2, 40) / 100);
    /* a quarter: gains whose low band noise level lies at the limit of 0.5 (a ratio of about 0.248) */
    if (random_range(0, 3) == 0) for (int i = 0; i < HVQ_NF_GROUPS; i++) nf_gains[i] = (Word32)((long long)pe_gains[i] * random_range(2440, 2560) / 10000);
    put1("rate", rate); put1("bwidth", st->bwidth_fx); put1("num_bits", num_bits); put1("npeaks", npeaks);
    put16("peaks", peaks, HVQ_MAX_PEAKS); put32("nf_gains", nf_gains, HVQ_NF_GROUPS); put32("pe_gains", pe_gains, HVQ_NF_GROUPS);
    put16("ynrm", ynrm, NB_SFM); put16("r", R, NB_SFM); put32("coefs", coefs, 960);
    Word16 bits = hvq_enc_fx(st, rate, (Word16)num_bits, npeaks, ynrm, R, peaks, nf_gains, noise_level, pe_gains, coefs, coefs_out);
    arrow();
    put1("bits", bits); put16("out_peaks", peaks, HVQ_MAX_PEAKS); put32("out_nf_gains", nf_gains, HVQ_NF_GROUPS); put16("out_r", R, NB_SFM);
    put16("noise_level", noise_level, HVQ_BWE_NOISE_BANDS); put32("coefs_out", coefs_out, 960); put_indices(st); put_rc(st);
    end_line();
    free(st);
}

/* ------------------------------------------------------------------------------------------ */
/* HQ generic (32-bit)                                                                        */
/* ------------------------------------------------------------------------------------------ */

static void case_norm_spec(void)
{
    Word32 org[L_FRAME32k], signal[L_FRAME32k];
    static const int offsets[] = {80, 144};
    int offset = offsets[random_range(0, 1)];
    int kind = random_range(0, 4); /* 0..1 HQ core, 2 SWB, 3 FB, 4 WB */
    int core = kind <= 1 ? HQ_CORE : ACELP_CORE;
    int extl = kind <= 1 ? -1 : kind == 2 ? SWB_BWE : kind == 3 ? FB_BWE : WB_BWE;
    int mode = random_range(0, 2) == 0 ? HARMONIC : (random_range(0, 1) ? NORMAL : TRANSIENT);
    int core_type = kind <= 1 ? -1 : random_range(0, 1);
    Word16 prev = (Word16)random_range(8, 40), prev_in;
    if (kind >= 2) offset = 0;
    gen_spectrum(org, 640, random_range(0, 2));
    prev_in = prev;
    memset(signal, 0, sizeof(signal));
    put1("core", core); put1("extl", extl); put1("mode", mode); put1("core_type", core_type); put1("offset", offset); put1("prev", prev);
    put32("org", org, 640);
    get_normalize_spec_fx_32((Word16)core, (Word16)extl, (Word16)mode, (Word16)core_type, org, signal, &prev, (Word16)offset);
    (void)prev_in;
    arrow();
    put32("signal", signal, 640); put1("out_prev", prev);
    end_line();
}

static void case_tonality(void)
{
    Word32 org[80], gen[80], sfm_org = 0, sfm_gen = 0;
    int length = random_range(0, 1) ? 16 * random_range(1, 5) : random_range(1, 80);
    gen_spectrum(org, length, random_range(0, 1)); gen_spectrum(gen, length, random_range(0, 1));
    if (random_range(0, 8) == 0) for (int i = 0; i < length; i++) gen[i] = 0;
    put1("length", length); put32("org", org, length); put32("gen", gen, length);
    calculate_tonality_fx_32(org, gen, &sfm_org, &sfm_gen, (Word16)length);
    arrow();
    put1("sfm_org", sfm_org); put1("sfm_gen", sfm_gen);
    end_line();
}

static void case_energy_control(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 org[L_FRAME32k];
    Word16 factor[SWB_FENV];
    static const int offsets[] = {80, 144};
    int hq = random_range(0, 2) != 0;
    int offset = hq ? offsets[random_range(0, 1)] : 0;
    int extl = hq ? -1 : (random_range(0, 1) ? SWB_BWE : WB_BWE);
    int mode = random_range(0, 2) == 0 ? HARMONIC : NORMAL;
    int coder_type = random_range(0, 1) ? AUDIO : GENERIC;
    st->extl_fx = (Word16)extl; st->total_brate_fx = random_range(0, 1) ? 8000 : 13200;
    st->prev_L_swb_norm1_fx = (Word16)random_range(8, 40);
    gen_spectrum(org, 640, random_range(0, 2));
    memset(factor, 0, sizeof(factor));
    put1("hq", hq); put1("offset", offset); put1("extl", extl); put1("mode", mode); put1("coder_type", coder_type);
    put1("total_rate", st->total_brate_fx); put1("prev", st->prev_L_swb_norm1_fx); put32("org", org, 640);
    energy_control_fx_32(st, hq ? HQ_CORE : ACELP_CORE, (Word16)mode, (Word16)coder_type, org, (Word16)offset, factor);
    arrow();
    put16("factor", factor, SWB_FENV); put1("out_prev", st->prev_L_swb_norm1_fx);
    end_line();
    free(st);
}

static void case_hq_class(void)
{
    Word32 coefs[L_FRAME32k];
    int offset = random_range(0, 1) ? 80 : 144;
    gen_spectrum(coefs, 640, random_range(0, 2));
    put1("offset", offset); put32("coefs", coefs, 640);
    Word16 clas = decision_hq_generic_class_fx_32(coefs, (Word16)offset);
    arrow();
    put1("class", clas);
    end_line();
}

static void case_msvq2(void)
{
    Word16 fenv[SWB_FENV], w_env[SWB_FENV], indice[HQ_GENERIC_NVQIDX] = {0};
    for (int i = 0; i < SWB_FENV; i++) {
        fenv[i] = (Word16)random_range(-1500, 1500) ;
        w_env[i] = (Word16)random_range(2000, 8192);
    }
    put16("fenv", fenv, SWB_FENV); put16("w_env", w_env, SWB_FENV);
    msvq_interpol_2_fx(fenv, w_env, indice, SWB_FENV - 2);
    arrow();
    put16("out_fenv", fenv, SWB_FENV - 2); put16("indice", indice, 5);
    end_line();
}

static void case_generic(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 coefs[L_FRAME48k];
    Word16 fenv[HQ_FB_FENV], exc = 0;
    static const int offsets[] = {80, 144};
    int offset = offsets[random_range(0, 1)];
    st->bwidth_fx = (Word16)(random_range(0, 1) ? FB : SWB);
    st->hq_generic_speech_class_fx = (Word16)random_range(0, 1);
    st->prev_L_swb_norm1_fx = (Word16)random_range(8, 40);
    gen_spectrum(coefs, 960, random_range(0, 2));
    memset(fenv, 0, sizeof(fenv));
    put1("offset", offset); put1("bwidth", st->bwidth_fx); put1("speech_class", st->hq_generic_speech_class_fx);
    put1("prev", st->prev_L_swb_norm1_fx); put32("coefs", coefs, 960);
    hq_generic_encoding_fx(coefs, fenv, (Word16)offset, st, &exc);
    arrow();
    put16("fenv", fenv, HQ_FB_FENV); put1("exc", exc); put1("out_prev", st->prev_L_swb_norm1_fx); put_indices(st);
    end_line();
    free(st);
}

/* ------------------------------------------------------------------------------------------ */
/* the high rate coder                                                                        */
/* ------------------------------------------------------------------------------------------ */

static void case_hr(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 t_audio[L_FRAME48k];
    int length = pick_length(), transient = random_range(0, 7) == 0;
    int rate = pick_rate(length);
    int num_bits = rate / 50 - random_range(0, 24);
    if (random_range(0, 3) == 0) num_bits = (rate / 50) * random_range(70, 95) / 100; /* a frame short of bits */
    Word16 nb = (Word16)num_bits;
    random_hq_state(st, length, rate);
    memset(t_audio, 0, sizeof(t_audio));
    gen_spectrum(t_audio, length, random_range(0, 2) ? 1 : 0);
    put1("length", length); put1("transient", transient); put1("num_bits", num_bits); put_class_state_in(st);
    put32("t_audio", t_audio, length);
    hq_hr_enc_fx(st, t_audio, (Word16)length, &nb, (Word16)transient);
    arrow();
    put1("out_num_bits", nb); put32("out_t_audio", t_audio, length); put_class_state(st); put_indices(st); put_rc(st);
    end_line();
    free(st);
}

static void case_core(void)
{
    Encoder_State_fx *st = hq_new_state();
    static const int frames[] = {320, 640, 960};
    int input_frame = frames[random_range(0, 2)];
    int rate = pick_rate(input_frame);
    Word16 audio[L_FRAME48k];
    random_hq_state(st, input_frame, rate);
    st->bwidth_fx = (Word16)bwidth_of(input_frame);
    st->old_input_signal_fx = st->input_buff;
    for (int i = 0; i < 2 * L_FRAME48k && i < 1965; i++) st->input_buff[i] = (Word16)random_range(-7000, 7000);
    for (int i = 0; i < input_frame; i++) audio[i] = (Word16)(random_range(0, 5) == 0 ? random_range(-12000, 12000) : random_range(-3000, 3000));
    /* tonal frames: the harmonic classes need a spectrum with peaks */
    if (random_range(0, 1)) {
        int period = random_range(6, 40);
        for (int i = 0; i < 2 * L_FRAME48k && i < 1965; i++) st->input_buff[i] = (Word16)(9000 * ((i / (period / 2 + 1)) % 2 ? 1 : -1) + random_range(-500, 500));
        for (int i = 0; i < input_frame; i++) audio[i] = (Word16)(9000 * ((i / (period / 2 + 1)) % 2 ? 1 : -1) + random_range(-500, 500));
    }
    /* an attack: quiet, then loud, so that the transient detector fires */
    if (random_range(0, 2) == 0) {
        int attack = random_range(input_frame / 2, input_frame - 8);
        for (int i = 0; i < 2 * L_FRAME48k && i < 1965; i++) st->input_buff[i] = (Word16)random_range(-30, 30);
        for (int i = 0; i < input_frame; i++) audio[i] = (Word16)(i < attack ? random_range(-30, 30) : random_range(-20000, 20000));
    }
    st->tcx_cfg.tcx_curr_overlap_mode = (Word16)(2 + random_range(0, 2));
    st->nb_bits_tot_fx = (Word16)random_range(0, 6);
    for (int i = 0; i < L_FRAME32k; i++) st->old_out_fx[i] = (Word16)random_range(-50, 50);
    put1("input_frame", input_frame); put_class_state_in(st); put1("curr_overlap", st->tcx_cfg.tcx_curr_overlap_mode);
    put1("nb_bits_tot", st->nb_bits_tot_fx); put16("history", st->input_buff, input_frame); put16("audio", audio, input_frame);
    hq_core_enc_fx(st, audio, (Word16)input_frame, NORMAL_HQ_CORE, 0);
    arrow();
    put1("out_nb_acelp", st->Nb_ACELP_frames_fx); put1("out_last_overlap", st->tcx_cfg.tcx_last_overlap_mode);
    put1("out_curr_overlap", st->tcx_cfg.tcx_curr_overlap_mode); put_class_state(st);
    put_indices(st);
    end_line();
    free(st);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } cases[] = {
        {"delta_hf", case_delta_hf}, {"norm_envelop", case_norm_envelop}, {"w_vquant", case_w_vquant}, {"diffcod", case_diffcod},
        {"diff_env", case_diff_env}, {"reorder", case_reorder}, {"normalize", case_normalize}, {"noise_adjust", case_noise_adjust},
        {"classifier", case_classifier}, {"hvq_classifier", case_hvq_classifier}, {"quant_lc", case_quant_lc},
        {"sparse_pos", case_sparse_pos}, {"code_pos", case_code_pos}, {"quant_peaks", case_quant_peaks},
        {"peak_vq", case_peak_vq}, {"hvq_enc", case_hvq_enc}, {"norm_spec", case_norm_spec}, {"tonality", case_tonality},
        {"energy_control", case_energy_control}, {"hq_class", case_hq_class}, {"msvq2", case_msvq2},
        {"generic", case_generic}, {"hr", case_hr}, {"core", case_core},
    };
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    /* the reference spins on a frame with no bits to allocate: fail instead of hanging */
    alarm(120);
    for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        if (strcmp(argv[2], cases[k].name)) continue;
        for (long i = 0, n = atol(argv[3]); i < n; i++) cases[k].run();
        return 0;
    }
    fprintf(stderr, "unknown function %s\n", argv[2]);
    return 2;
}
