/* Function-level oracle for the pure functions of the SC-VBR encoder: the prototype analysis and
 * quantiser of lib_com/wi_fx.c (DTFS_sub_fx, DTFS_freq_corr_fx, DTFS_alignment_extract_td_fx,
 * DTFS_alignment_fine_new_fx, DTFS_getEngy_P2A_fx, DTFS_getEngy_band_fx, DTFS_getEngy_band_wb_fx,
 * DTFS_peaktoaverage_fx, ppp_extract_pitch_period_fx, getSpEngyFromResAmp_fx, quant_target_fx,
 * LPCPowSpect_fx, erb_diff_fx (static), DTFS_quant_cw_fx, DTFS_poleFilter_fx), erb_diff_search_fx of
 * lib_com/tools_fx.c, quantize_uvg_fx and normalize_arr (static) of lib_enc/nelp_enc_fx.c and
 * synthesis_filter_fx of lib_enc/voiced_enc_fx.c.
 *
 * The prototypes are built the way the encoder builds them (DTFS_to_fs_fx of a pitch cycle, then the
 * polar domain and the cut-offs normalised by 12800 for the quantiser), with the pitch lags,
 * bandwidths and gains the PPP coder sees. The functions that take the encoder state are proven on
 * the real encoder's calls by enc_scvbr_capture.c. */
#include "harness.h"
#include "../../c-code/lib_com/wi_fx.c" /* the static erb_diff_fx */
#include "../../c-code/lib_enc/nelp_enc_fx.c" /* the static normalize_arr */
#include "../../c-code/lib_enc/voiced_enc_fx.c"

#define TAB (PIT_MAX * 4 + 1)

static void put_dtfs(const char *prefix, const DTFS_STRUCTURE_FX *x)
{
    char name[64];
    snprintf(name, sizeof name, "%s_a", prefix); put16(name, x->a_fx, MAXLAG_WI);
    snprintf(name, sizeof name, "%s_b", prefix); put16(name, x->b_fx, MAXLAG_WI);
    Word16 s[7] = {x->lag_fx, x->nH_fx, x->nH_4kHz_fx, x->upper_cut_off_freq_of_interest_fx,
                   x->upper_cut_off_freq_fx, x->Fs_fx, x->Q};
    snprintf(name, sizeof name, "%s_s", prefix); put16(name, s, 7);
}

/* the first n harmonics of a result (the reference leaves the rest uninitialised) and the fields it sets */
static void put_dtfs_head(const char *prefix, const DTFS_STRUCTURE_FX *x, int n)
{
    char name[64];
    snprintf(name, sizeof name, "%s_a", prefix); put16(name, x->a_fx, n);
    snprintf(name, sizeof name, "%s_b", prefix); put16(name, x->b_fx, n);
    Word16 s[6] = {x->lag_fx, x->nH_fx, x->nH_4kHz_fx, x->upper_cut_off_freq_of_interest_fx,
                   x->upper_cut_off_freq_fx, x->Q};
    snprintf(name, sizeof name, "%s_s", prefix); put16(name, s, 6);
}

/* One pitch cycle of excitation-like signal: a pulse plus decaying noise at a random level. */
static void cycle(Word16 *x, int n)
{
    int mode = random_range(0, 3);
    int level = 1 << random_range(4, 14);
    if (mode == 0) random_signal(x, n, level);
    else if (mode == 1) for (int i = 0; i < n; i++) x[i] = random16();
    else {
        for (int i = 0; i < n; i++) x[i] = (Word16)random_range(-level / 16, level / 16);
        int p = random_range(0, n - 1);
        x[p] = (Word16)(next_random() & 1 ? level : -level);
        if (p + 1 < n) x[p + 1] = (Word16)(-level / 2);
    }
    if (mode == 3 && next_random() % 8 == 0) for (int i = 0; i < n; i++) x[i] = 0;
}

static Word16 ppp_lag(void) { return (Word16)(next_random() % 4 ? random_range(34, 150) : random_range(19, 201)); }

/* A prototype as the PPP coder of the given bandwidth class builds it: DTFS_to_fs_fx of a pitch cycle. */
static void ppp_prototype(DTFS_STRUCTURE_FX *x, Word16 lag, Word16 *S, Word16 *C)
{
    Word16 sig[2 * MAXLAG_WI + 100];
    int wide = (int)(next_random() % 2);
    cycle(sig, lag);
    GetSinCosTab_fx(lag, S, C);
    DTFS_to_fs_fx(sig, lag, x, wide ? 16000 : 8000, 0, S, C);
    x->Q = add(x->Q, (Word16)random_range(-1, 8));
}

/* the polar prototype of ppp_quarter_encoder_fx, cut-offs normalised by 12800 in Q15 */
static void quant_prototype(DTFS_STRUCTURE_FX *x, Word16 lag, Word16 *S, Word16 *C)
{
    ppp_prototype(x, lag, S, C);
    DTFS_car2pol_fx(x);
    x->upper_cut_off_freq_fx = (Word16)L_shr(L_mult(x->upper_cut_off_freq_fx, 10486), 13);
    x->upper_cut_off_freq_of_interest_fx = (Word16)L_shr(L_mult(x->upper_cut_off_freq_of_interest_fx, 10486), 13);
}

static void random_lpc(Word16 *lpc)
{
    lpc[0] = 4096;
    for (int i = 1; i <= M; i++) lpc[i] = (Word16)random_range(-6000 * (M + 1 - i) / M, 6000 * (M + 1 - i) / M);
}

static void case_dtfs_sub(void)
{
    Word16 S[TAB], C[TAB];
    DTFS_STRUCTURE_FX *x1 = DTFS_new_fx(), *x2 = DTFS_new_fx();
    Word16 lag1 = ppp_lag(), lag2 = next_random() % 4 ? lag1 : ppp_lag();
    ppp_prototype(x1, lag1, S, C);
    ppp_prototype(x2, lag2, S, C);
    x2->Q = add(x1->Q, (Word16)random_range(-4, 4));
    put_dtfs("x1", x1); put_dtfs("x2", x2);
    DTFS_STRUCTURE_FX r = DTFS_sub_fx(*x1, *x2);
    put1("n", x1->lag_fx / 2 + 1);
    arrow(); put_dtfs_head("r", &r, x1->lag_fx / 2 + 1); end_line();
    free(x1); free(x2);
}

static void case_dtfs_freq_corr(void)
{
    Word16 S[TAB], C[TAB], qout = -99;
    DTFS_STRUCTURE_FX *x1 = DTFS_new_fx(), *x2 = DTFS_new_fx();
    Word16 lag2 = ppp_lag(), lag1 = next_random() % 4 ? lag2 : (Word16)random_range(19, lag2);
    ppp_prototype(x1, lag1, S, C);
    ppp_prototype(x2, lag2, S, C);
    Word16 lband = 100, hband = 3700;
    if (next_random() % 3 == 0) { lband = (Word16)random_range(0, 2000); hband = (Word16)random_range(lband, 4000); }
    /* the correlation is bounded by the harmonics below 4 kHz of the second prototype, whatever the band */
    if (next_random() % 4 == 0) { lband = (Word16)random_range(0, 3000); hband = (Word16)random_range(lband, 6400); }
    put_dtfs("x1", x1); put_dtfs("x2", x2); put1("lband", lband); put1("hband", hband);
    Word32 r = DTFS_freq_corr_fx(*x1, *x2, lband, hband, &qout);
    arrow(); put1("r", r); put1("qout", qout); end_line();
    free(x1); free(x2);
}

static void case_alignment_extract_td(void)
{
    Word16 x1[2 * MAXLAG_WI + 100], x2[2 * MAXLAG_WI + 100];
    Word16 lag = ppp_lag();
    cycle(x1, lag);
    if (next_random() & 1) for (int i = 0; i < lag; i++) x2[i] = x1[(i + random_range(0, 8)) % lag];
    else cycle(x2, lag);
    put16("x1", x1, lag); put16("x2", x2, lag); put1("lag", lag);
    Word16 idx = DTFS_alignment_extract_td_fx(x1, x2, lag);
    arrow(); put1("idx", idx); end_line();
}

static void case_alignment_fine_new(void)
{
    Word16 S[TAB], C[TAB];
    DTFS_STRUCTURE_FX *x1 = DTFS_new_fx(), *x2 = DTFS_new_fx();
    Word16 lag2 = ppp_lag(), lag1 = next_random() % 4 ? lag2 : (Word16)random_range(19, lag2);
    ppp_prototype(x1, lag1, S, C);
    ppp_prototype(x2, lag2, S, C);
    GetSinCosTab_fx(lag2, S, C);
    put_dtfs("x1", x1); put_dtfs("x2", x2);
    Word16 shift = DTFS_alignment_fine_new_fx(*x1, *x2, S, C);
    arrow(); put1("shift", shift); end_line();
    free(x1); free(x2);
}

static void case_dtfs_get_engy(void)
{
    Word16 S[TAB], C[TAB];
    DTFS_STRUCTURE_FX *x = DTFS_new_fx();
    ppp_prototype(x, ppp_lag(), S, C);
    static const Word16 bands[][2] = {{1500, 4000}, {1500, 3300}, {0, 2000}, {2000, 6400}, {0, 4000}, {500, 2500}, {100, 3700}};
    int b = (int)(next_random() % 7);
    Word16 lband = bands[b][0], hband = bands[b][1];
    if (next_random() % 4 == 0) { lband = (Word16)random_range(0, 3000); hband = (Word16)random_range(lband, 6400); }
    put_dtfs("x", x); put1("lband", lband); put1("hband", hband);
    Word32 p2a = DTFS_getEngy_P2A_fx(x), band = DTFS_getEngy_band_fx(*x, lband, hband), wb = DTFS_getEngy_band_wb_fx(*x, lband, hband);
    arrow(); put1("p2a", p2a); put1("band", band); put1("wb", wb); end_line();
    free(x);
}

static void case_dtfs_peaktoaverage(void)
{
    Word16 S[TAB], C[TAB], qpos = -77, qneg = -88;
    DTFS_STRUCTURE_FX *x = DTFS_new_fx();
    ppp_prototype(x, ppp_lag(), S, C);
    Word32 pos = 0x5a5a5a5a, neg = 0x5a5a5a5a;
    put_dtfs("x", x);
    DTFS_peaktoaverage_fx(*x, &pos, &qpos, &neg, &qneg);
    arrow(); put1("pos", pos); put1("qpos", qpos); put1("neg", neg); put1("qneg", qneg); end_line();
    free(x);
}

static void case_ppp_extract_pitch_period(void)
{
    Word16 in[L_FRAME], out[L_FRAME], oob = -1, spike;
    Word16 l = (Word16)(next_random() % 5 ? random_range(19, 128) : random_range(19, 201));
    int level = 1 << random_range(4, 14);
    int mode = (int)(next_random() % 3);
    for (int i = 0; i < L_FRAME; i++) in[i] = (Word16)random_range(-level / 8, level / 8);
    if (mode != 2) {
        /* a pulse train of the lag, the pulse near the start, in the middle or at the end of the cycle */
        int phase = mode == 0 ? random_range(0, l - 1) : random_range(l / 2 - 3, l / 2 + 3);
        for (int p = L_FRAME - l + phase; p >= 0; p -= l) in[p] = (Word16)(next_random() & 1 ? level : -level);
        for (int p = L_FRAME - l + phase + l; p < L_FRAME; p += l) in[p] = (Word16)(next_random() & 1 ? level : -level);
        if (next_random() % 5 == 0) for (int i = 0; i < L_FRAME; i++) in[i] = (Word16)(in[i] / 8);
    } else {
        cycle(in, L_FRAME);
    }
    for (int i = 0; i < L_FRAME; i++) out[i] = 0x1234;
    Word16 qres = (Word16)random_range(0, 12);
    put16("in", in, L_FRAME); put1("l", l); put1("qres", qres);
    spike = ppp_extract_pitch_period_fx(in, out, l, &oob, qres);
    arrow(); put1("spike", spike); put1("oob", oob); put16("out", out, oob ? 0 : l); end_line();
}

static void put_quant_input(DTFS_STRUCTURE_FX *x, Word16 *lpc, Word16 lag)
{
    Word16 S[TAB], C[TAB];
    quant_prototype(x, lag, S, C);
    random_lpc(lpc);
    put_dtfs("x", x); put16("lpc", lpc, M + 1);
}

static void case_get_sp_engy(void)
{
    Word16 S[TAB], C[TAB], lpc[M + 1];
    DTFS_STRUCTURE_FX *x = DTFS_new_fx();
    Word16 lag = ppp_lag();
    put_quant_input(x, lpc, lag);
    GetSinCosTab_fx(lag, S, C);
    Word16 lband = (Word16)(next_random() & 1 ? 0 : 2828);
    Word16 hband = (Word16)(lband == 0 ? 2828 : x->upper_cut_off_freq_fx);
    if (next_random() % 4 == 0) { lband = (Word16)random_range(0, 16000); hband = (Word16)random_range(lband, 16384); }
    put1("lband", lband); put1("hband", hband);
    Word32 en = getSpEngyFromResAmp_fx(x, lband, hband, lpc, S, C);
    arrow(); put1("en", en); end_line();
    free(x);
}

static void case_quant_target(void)
{
    Word16 S[TAB], C[TAB], lpc[M + 1], w[2], target[2];
    DTFS_STRUCTURE_FX *x = DTFS_new_fx();
    Word16 lag = ppp_lag();
    put_quant_input(x, lpc, lag);
    GetSinCosTab_fx(lag, S, C);
    quant_target_fx(x, lpc, w, target, S, C);
    arrow(); put16("w", w, 2); put16("target", target, 2); put_dtfs("x", x); end_line();
    free(x);
}

static void case_lpc_pow_spect(void)
{
    Word16 slot[24], mfreq[24], lpc[M + 1], out[24];
    Word16 lag = ppp_lag(), num_erb = (Word16)(next_random() & 1 ? 24 : 22);
    erb_slot_fx(lag, slot, mfreq, num_erb);
    random_lpc(lpc);
    for (int i = 0; i < M + 1; i++) lpc[i] = mult_r(lpc[i], pwf78_fx[i]);
    for (int i = 0; i < 24; i++) out[i] = -333;
    put16("mfreq", mfreq, num_erb); put1("num_erb", num_erb); put16("lpc", lpc, M + 1);
    LPCPowSpect_fx(mfreq, num_erb, lpc, M + 1, out);
    arrow(); put16("out", out, num_erb); end_line();
}

/* the ERB amplitudes of a prototype of the lag, as DTFS_to_erb_fx gives them */
static void erb_of_lag(Word16 *erb, Word16 lag, Word16 num_erb)
{
    Word16 S[TAB], C[TAB];
    DTFS_STRUCTURE_FX *x = DTFS_new_fx();
    ppp_prototype(x, lag, S, C);
    DTFS_car2pol_fx(x);
    x->upper_cut_off_freq_fx = (Word16)(num_erb == NUM_ERB_WB ? 6400 : 4000);
    for (int i = 0; i < 24; i++) erb[i] = 0;
    DTFS_to_erb_fx(*x, erb);
    free(x);
}

static void case_erb_diff(void)
{
    Word16 prev[24], curr[24], lpc[M + 1], index[2] = {-5, -5};
    Word16 pl = ppp_lag(), l = next_random() % 5 ? (Word16)random_range(pl - 11 < 19 ? 19 : pl - 11, pl + 13 > 201 ? 201 : pl + 13) : ppp_lag();
    Word16 num_erb = (Word16)(next_random() & 1 ? 24 : 22);
    erb_of_lag(prev, pl, num_erb);
    erb_of_lag(curr, l, num_erb);
    random_lpc(lpc);
    put16("prev", prev, 24); put1("pl", pl); put16("curr", curr, 24); put1("l", l); put16("lpc", lpc, M + 1);
    put1("num_erb", num_erb);
    erb_diff_fx(prev, pl, curr, l, lpc, index, num_erb);
    arrow(); put16("index", index, 2); end_line();
}

static void case_erb_diff_search(void)
{
    Word16 prev[24], curr[24], dif[24], pow_spec[24], index;
    int which = (int)(next_random() % 3);
    const Word16 *cb = which == 0 ? AmpCB1_NB_fx : which == 1 ? AmpCB2_NB_fx : AmpCB2_WB_fx;
    Word16 dim = (Word16)(which == 0 ? 10 : which == 1 ? 9 : 11), offset = (Word16)(which == 0 ? 1 : 11);
    for (int i = 0; i < 24; i++) {
        prev[i] = (Word16)random_range(-2000, 20000);
        curr[i] = (Word16)random_range(-2000, 20000);
        dif[i] = sub(curr[i], prev[i]);
        pow_spec[i] = (Word16)(next_random() % 6 == 0 ? 0 : random_range(1, 32767) >> random_range(0, 12));
    }
    put16("prev", prev, 24); put16("curr", curr, 24); put16("dif", dif, 24); put16("pow", pow_spec, 24);
    put1("which", which);
    index = erb_diff_search_fx(prev, curr, dif, pow_spec, cb, 64, dim, offset);
    arrow(); put1("index", index); end_line();
}

static void case_quant_cw(void)
{
    Word16 S[TAB], C[TAB], lpc[M + 1], amp[2] = {-9, -9}, lasterb[24], power = -9;
    DTFS_STRUCTURE_FX *x = DTFS_new_fx();
    Word16 pl = ppp_lag(), lag = next_random() % 5 ? (Word16)random_range(pl - 11 < 19 ? 19 : pl - 11, pl + 13 > 201 ? 201 : pl + 13) : ppp_lag();
    Word16 last_l = (Word16)random_range(-2000, 12000), last_h = (Word16)random_range(-2000, 12000);
    put_quant_input(x, lpc, lag);
    GetSinCosTab_fx(lag, S, C);
    erb_of_lag(lasterb, pl, (Word16)(x->upper_cut_off_freq_fx == 0x4000 ? 24 : 22));
    put1("pl", pl); put1("last_l", last_l); put1("last_h", last_h); put16("lasterb", lasterb, 24);
    Word16 flag = DTFS_quant_cw_fx(x, pl, lpc, &power, amp, &last_l, &last_h, lasterb, S, C);
    arrow(); put1("flag", flag); put1("power", power); put16("amp", amp, 2); put1("last_l", last_l);
    put1("last_h", last_h); put_dtfs("x", x); end_line();
    free(x);
}

static void case_pole_filter(void)
{
    Word16 S[TAB], C[TAB], lpc[M + 1];
    DTFS_STRUCTURE_FX *x = DTFS_new_fx();
    Word16 lag = ppp_lag();
    ppp_prototype(x, lag, S, C);
    GetSinCosTab_fx(lag, S, C);
    random_lpc(lpc);
    put_dtfs("x", x); put16("lpc", lpc, M + 1);
    DTFS_poleFilter_fx(x, lpc, M + 1, S, C);
    arrow(); put_dtfs("x", x); end_line();
    free(x);
}

static void case_quantize_uvg(void)
{
    Word16 G[10], iG1 = -1, iG2[2] = {-1, -1}, quant[10];
    static const Word16 bands[3] = {NB, WB, SWB};
    Word16 bwidth = bands[next_random() % 3];
    int level = 1 << random_range(0, 13);
    int mode = (int)(next_random() % 4);
    for (int i = 0; i < 10; i++) {
        G[i] = (Word16)random_range(0, level);
        if (mode == 1) G[i] = (Word16)(G[i % 5 < 3 ? i : 5 + i % 5] / 2);
        if (mode == 2 && i < 5) G[i] = 0;
        if (mode == 3) G[i] = 0;
    }
    for (int i = 0; i < 10; i++) quant[i] = -1;
    put16("g", G, 10); put1("bwidth", bwidth);
    quantize_uvg_fx(G, &iG1, iG2, quant, bwidth);
    arrow(); put1("ig1", iG1); put16("ig2", iG2, 2); put16("quant", quant, 10); end_line();
}

static void case_normalize_arr(void)
{
    Word16 arr[10], qf = -99;
    int level = 1 << random_range(0, 15);
    int zero = next_random() % 6 == 0;
    for (int i = 0; i < 10; i++) arr[i] = (Word16)(zero ? 0 : random_range(-level, level - 1));
    Word16 hdr = (Word16)random_range(0, 6);
    put16("arr", arr, 10); put1("hdr", hdr);
    normalize_arr(arr, &qf, 10, hdr);
    arrow(); put16("arr", arr, 10); put1("qf", qf); end_line();
}

static void case_synthesis_filter(void)
{
    Word16 b[11], x[160], y[160], buf[10];
    int impulse = next_random() % 2;
    Word16 p = (Word16)(next_random() % 4 ? 10 : random_range(2, 10)), n = (Word16)(impulse ? 160 : random_range(1, 160));
    random_lpc(b);
    for (int i = 0; i < 160; i++) x[i] = (Word16)(impulse ? 0 : random_range(-3000, 3000));
    if (impulse) x[0] = 1;
    for (int i = 0; i < 10; i++) buf[i] = (Word16)(impulse ? 0 : random_range(-2000, 2000));
    put16("b", b, 11); put16("x", x, n); put16("buf", buf, 10); put1("p", p); put1("n", n);
    synthesis_filter_fx(b, x, y, buf, p, n);
    arrow(); put16("y", y, n); put16("buf", buf, 10); end_line();
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } table[] = {
        {"dtfs_sub", case_dtfs_sub}, {"dtfs_freq_corr", case_dtfs_freq_corr},
        {"dtfs_alignment_extract_td", case_alignment_extract_td}, {"dtfs_alignment_fine_new", case_alignment_fine_new},
        {"dtfs_get_engy", case_dtfs_get_engy}, {"dtfs_peaktoaverage", case_dtfs_peaktoaverage},
        {"ppp_extract_pitch_period", case_ppp_extract_pitch_period}, {"get_sp_engy", case_get_sp_engy},
        {"quant_target", case_quant_target}, {"lpc_pow_spect", case_lpc_pow_spect}, {"erb_diff", case_erb_diff},
        {"erb_diff_search", case_erb_diff_search}, {"quant_cw", case_quant_cw}, {"pole_filter", case_pole_filter},
        {"quantize_uvg", case_quantize_uvg}, {"normalize_arr", case_normalize_arr},
        {"synthesis_filter", case_synthesis_filter},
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
