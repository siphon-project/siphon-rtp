/* Function-level oracle for the encoder's algebraic codebook search: lib_enc/acelp_enc_util.c,
 * cod2t32_fx.c, cod4t64_fx.c, enc_acelp.c (the functions of the 4-track search and of the pulse
 * indexing), enc_acelpx.c, inov_enc_fx.c, and gain_enc_fx.c's gain_enc_amr_wb_fx, plus
 * lib_com/interpol_fx.c's Interpol_4.
 *
 *   corpus FUNCTION COUNT SEED, FUNCTION one of
 *     util_toeplitz util_weighted util_conv util_build_code util_setup_pos
 *     pulsesign findcandidates hh_corr search4 searchx4 indexing codearithp code43bit
 *     acelp_4t64 acelp_2t32 acelp_1t64 inov_encode interpol4 gain_amr_wb
 *
 * The inputs are what the encoder feeds each function: an impulse response decaying from a few
 * thousand in Q12, a target that is a random walk, dn from the reference's own corr_xh_fx, Rw from
 * its own E_ACELP_hh_corr, codes from its own searches. Functions that push indices print the
 * occupied slots of the list of indices before and after, and the STL Carry in and out (the
 * arithmetic coding of the tracks accumulates through it).
 */
#include "harness.h"

#include "../../c-code/lib_enc/cod2t32_fx.c"
#include "../../c-code/lib_enc/cod4t64_fx.c"
#include "../../c-code/lib_enc/enc_acelp.c"
#include "../../c-code/lib_enc/enc_acelpx.c"
#include "../../c-code/lib_enc/acelp_enc_util.c"
#include "../../c-code/lib_enc/inov_enc_fx.c"

#define SUBFR 64
#define PULSE_TABLE_ENTRIES 41

static Indice_fx list_storage[MAX_NUM_INDICES];

static const int amrwb_rates[] = {6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850};

static Encoder_State_fx *new_state(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    memset(list_storage, 0, sizeof(list_storage));
    st->ind_list_fx = list_storage;
    reset_indices_enc_fx(st);
    return st;
}

/* Some indices already in the list, as the frame holds before the subframe loop. */
static void prefill(Encoder_State_fx *st)
{
    int count = random_range(0, 6);
    for (int i = 0; i < count; i++) {
        int width = random_range(1, 16);
        push_next_indice_fx(st, (UWord16)(next_random() & ((1u << width) - 1)), (Word16)width);
    }
    /* sometimes the previous subframe's innovation index is already in the list */
    if (next_random() & 1) {
        for (int i = 0; i < random_range(1, 3); i++)
            push_indice_fx(st, IND_PITCH, (UWord16)(next_random() & 255), 8);
    }
}

/* The occupied slots of the list and the counters, under the given prefix. */
static void put_indices(const char *prefix, const Encoder_State_fx *st)
{
    int count = 0;
    char name[32];
    for (int i = 0; i < MAX_NUM_INDICES; i++) count += st->ind_list_fx[i].nb_bits != -1;
    printf(" %sslot=", prefix);
    for (int i = 0, n = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) printf(n++ ? ",%d" : "%d", i);
    printf(" %svalue=", prefix);
    for (int i = 0, n = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) printf(n++ ? ",%u" : "%u", (unsigned)st->ind_list_fx[i].value);
    printf(" %sbits=", prefix);
    for (int i = 0, n = 0; i < MAX_NUM_INDICES; i++)
        if (st->ind_list_fx[i].nb_bits != -1) printf(n++ ? ",%d" : "%d", st->ind_list_fx[i].nb_bits);
    snprintf(name, sizeof(name), "%snext", prefix);
    put1(name, st->next_ind_fx);
    snprintf(name, sizeof(name), "%slast", prefix);
    put1(name, st->last_ind_fx);
    snprintf(name, sizeof(name), "%stotal", prefix);
    put1(name, st->nb_bits_tot_fx);
    (void)count;
}

/* An impulse response (Q12) of a few thousand decaying with random sign changes. */
static void random_response(Word16 *h)
{
    int amplitude = random_range(600, 4096);
    int value = amplitude;
    for (int k = 0; k < SUBFR; k++) {
        h[k] = (Word16)value;
        value = value * random_range(-96, 96) / 100;
        if (value == 0 && (next_random() & 3) == 0) value = random_range(-3, 3);
    }
}

/* A sparse code vector: nb pulses of +-512 (a second pulse on a position of the same sign doubles
 * it; one of the opposite sign is placed elsewhere, as the search never cancels a pulse). */
static void random_code(Word16 *code, int nb)
{
    memset(code, 0, SUBFR * sizeof(Word16));
    for (int i = 0; i < nb; i++) {
        int position = random_range(0, SUBFR - 1);
        Word16 amplitude = (next_random() & 1) ? 512 : -512;
        if (code[position] != 0 && (code[position] > 0) != (amplitude > 0)) amplitude = code[position] > 0 ? 512 : -512;
        code[position] += amplitude;
    }
}

static void scene(Word16 *h, Word16 *x, Word16 *cn, Word16 *dn, Word16 *rw)
{
    random_response(h);
    random_signal(x, SUBFR, random_range(300, 6000));
    random_signal(cn, SUBFR, random_range(300, 6000));
    corr_xh_fx(x, dn, h);
    E_ACELP_hh_corr(h, rw, SUBFR, 3);
}

static long long config_field(const PulseConfig *config, int what)
{
    switch (what) {
    case 0: return config->bits;
    case 1: return config->nbiter;
    case 2: return config->alp;
    case 3: return config->nb_pulse;
    case 4: return config->fixedpulses;
    default: return config->codetrackpos;
    }
}

static void case_util_toeplitz(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], d[SUBFR];
    int highrate = (int)(next_random() & 1);
    Word16 j;
    scene(h, x, cn, dn, rw);
    put16("r", rw, SUBFR); put16("c", cn, SUBFR); put1("highrate", highrate);
    j = E_ACELP_toeplitz_mul(rw, cn, d, SUBFR, (Word16)highrate);
    arrow(); put16("d", d, SUBFR); put1("ret", j); end_line();
}

static void case_util_weighted(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], code[SUBFR], y[SUBFR];
    scene(h, x, cn, dn, rw);
    random_code(code, random_range(1, 24));
    put16("code", code, SUBFR); put16("h", h, SUBFR);
    memset(y, 0x5a, sizeof(y));
    E_ACELP_weighted_code(code, h, 12, y);
    arrow(); put16("y", y, SUBFR); end_line();
}

static void case_util_conv(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], out[SUBFR];
    scene(h, x, cn, dn, rw);
    put16("xn2", x, SUBFR); put16("h2", h, SUBFR);
    E_ACELP_conv(x, h, out);
    arrow(); put16("cn2", out, SUBFR); end_line();
}

static void case_util_build_code(void)
{
    Word16 codvec[40], sign[SUBFR], code[SUBFR], ind[NPMAXPT * 4];
    int nb = random_range(1, 36);
    int per_track[4] = {0, 0, 0, 0};
    for (int i = 0; i < nb; i++) {
        /* at most NPMAXPT pulses on a track: the list of positions holds no more */
        Word16 position;
        do position = (Word16)random_range(0, SUBFR - 1); while (per_track[position & 3] >= NPMAXPT);
        per_track[position & 3]++;
        codvec[i] = position;
    }
    for (int i = 0; i < SUBFR; i++) sign[i] = (next_random() & 1) ? 0x2000 : -0x2000;
    put1("nb_pulse", nb); put16("codvec", codvec, nb); put16("sign", sign, SUBFR);
    E_ACELP_build_code((Word16)nb, codvec, sign, code, ind);
    arrow(); put16("code", code, SUBFR); put16("ind", ind, NPMAXPT * 4); end_line();
}

static void case_util_setup_pos(void)
{
    int index = random_range(0, PULSE_TABLE_ENTRIES - 1);
    int k = random_range(0, 3);
    UWord8 ipos[NB_PULSE_MAX + 1];
    Word16 shown[NB_PULSE_MAX + 1];
    PulseConfig config = PulseConfTable[index];
    if (config.nb_pulse + 4 * k > 40) k = 0;
    memset(ipos, 0xee, sizeof(ipos));
    E_ACELP_setup_pulse_search_pos(&config, (Word16)k, ipos);
    put1("index", index); put1("k", k);
    arrow();
    for (int i = 0; i <= config.nb_pulse && i < NB_PULSE_MAX + 1; i++) shown[i] = ipos[i];
    put16("ipos", shown, config.nb_pulse + 1);
    end_line();
}

static void case_pulsesign(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], dn2[SUBFR], sign[SUBFR], vec[SUBFR];
    static const Word16 sign_vals[] = {0x7fff, 0x2000, 0x1000};
    Word16 alp = (Word16)random_range(4096, 16384);
    Word16 sign_val = sign_vals[next_random() % 3];
    scene(h, x, cn, dn, rw);
    put16("cn", cn, SUBFR); put16("dn", dn, SUBFR); put1("alp", alp); put1("sign_val", sign_val);
    E_ACELP_pulsesign(cn, dn, dn2, sign, vec, alp, sign_val, SUBFR);
    arrow(); put16("dn", dn, SUBFR); put16("dn2", dn2, SUBFR); put16("sign", sign, SUBFR); put16("vec", vec, SUBFR);
    end_line();
}

static void case_findcandidates(void)
{
    Word16 dn2[SUBFR], dn2_pos[32], pos_max[4];
    for (int i = 0; i < SUBFR; i++) dn2[i] = (Word16)random_range(0, (next_random() & 1) ? 32767 : 40);
    put16("dn2", dn2, SUBFR);
    E_ACELP_findcandidates(dn2, dn2_pos, pos_max);
    arrow(); put16("dn2", dn2, SUBFR); put16("dn2_pos", dn2_pos, 32); put16("pos_max", pos_max, 4);
    end_line();
}

static void case_hh_corr(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], y[SUBFR];
    Word16 bits = (Word16)random_range(2, 4), k;
    scene(h, x, cn, dn, rw);
    put16("x", h, SUBFR); put1("bits", bits);
    k = E_ACELP_hh_corr(h, y, SUBFR, bits);
    arrow(); put16("y", y, SUBFR); put1("ret", k); end_line();
}

static void case_search4(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], code[SUBFR], y[SUBFR];
    Word16 ind[NPMAXPT * 4 + 32];
    int index = random_range(0, PULSE_TABLE_ENTRIES - 1);
    PulseConfig config = PulseConfTable[index];
    scene(h, x, cn, dn, rw);
    put1("index", index); put16("dn", dn, SUBFR); put16("cn", cn, SUBFR); put16("h", h, SUBFR);
    memset(ind, 0, sizeof(ind));
    E_ACELP_4tsearch(dn, cn, h, code, &config, ind, y);
    arrow(); put16("dn", dn, SUBFR); put16("code", code, SUBFR); put16("ind", ind, NPMAXPT * 4);
    put16("y", y, SUBFR); end_line();
}

static void case_searchx4(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], code[SUBFR];
    Word16 ind[NPMAXPT * 4 + 32];
    int index = random_range(0, PULSE_TABLE_ENTRIES - 1);
    PulseConfig config = PulseConfTable[index];
    scene(h, x, cn, dn, rw);
    put1("index", index); put16("dn", dn, SUBFR); put16("cn", cn, SUBFR); put16("rw", rw, SUBFR);
    memset(ind, 0, sizeof(ind));
    E_ACELP_4tsearchx(dn, cn, rw, code, &config, ind);
    arrow(); put16("dn", dn, SUBFR); put16("code", code, SUBFR); put16("ind", ind, NPMAXPT * 4); end_line();
}

/* A valid code of a table configuration, found by the reference's own search. */
static void valid_code(int index, Word16 *code)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], y[SUBFR], ind[NPMAXPT * 4 + 32];
    PulseConfig config = PulseConfTable[index];
    scene(h, x, cn, dn, rw);
    E_ACELP_4tsearch(dn, cn, h, code, &config, ind, y);
}

static void case_indexing(void)
{
    Word16 code[SUBFR];
    UWord16 prm[10];
    Word16 shown[10], saved;
    int index = random_range(0, PULSE_TABLE_ENTRIES - 1);
    PulseConfig config = PulseConfTable[index];
    int words = (config.bits + 15) >> 4;
    Flag carry = (Flag)(next_random() & 1);
    valid_code(index, code);
    put1("index", index); put16("code", code, SUBFR); put1("carry", carry);
    memset(prm, 0, sizeof(prm));
    Carry = carry;
    saved = E_ACELP_indexing(code, &config, NB_TRACK_FCB_4T, (Word16 *)prm);
    for (int i = 0; i < words; i++) shown[i] = (Word16)prm[i];
    arrow(); put16("prm", shown, words); put1("ret", saved); put1("carry", Carry); end_line();
}

static void case_codearithp(void)
{
    Word16 code[SUBFR];
    UWord32 n, ps;
    Word16 p;
    int index = random_range(0, PULSE_TABLE_ENTRIES - 1);
    int track = random_range(0, 3);
    Flag carry = (Flag)(next_random() & 1);
    valid_code(index, code);
    put1("track", track); put16("code", code, SUBFR); put1("carry", carry);
    Carry = carry;
    E_ACELP_codearithp(code + track, &n, &ps, &p);
    arrow(); put1("n", n); put1("ps", ps); put1("p", p); put1("carry", Carry); end_line();
}

static void case_code43bit(void)
{
    Word16 code[SUBFR], p[4], saved;
    UWord32 ps[4];
    UWord16 idxs[3];
    int index = -1;
    for (int i = 0; i < PULSE_TABLE_ENTRIES; i++) if (PulseConfTable[i].bits == 43) index = i;
    valid_code(index, code);
    put16("code", code, SUBFR);
    saved = E_ACELP_code43bit(code, ps, p, idxs);
    arrow();
    put1("ps0", ps[0]); put1("ps1", ps[1]); put1("ps2", ps[2]); put1("ps3", ps[3]);
    put16("p", p, 4); put_u16("idxs", idxs, 3); put1("ret", saved); end_line();
}

static void case_acelp_4t64(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], code[SUBFR], y[SUBFR], ret;
    static const int amr_bits[] = {20, 36, 44, 52, 64, 72, 88};
    static const int evs_bits[] = {20, 28, 36, 43, 50, 62, 87};
    int amr = (int)(next_random() & 1);
    int nbbits = amr ? amr_bits[next_random() % 7] : evs_bits[next_random() % 7];
    int autoc = amr ? 0 : (int)(next_random() & 1);
    int cmpl = amr ? (int)(next_random() & 1) : random_range(0, 4);
    Flag carry = (Flag)(next_random() & 1);
    Encoder_State_fx *st = new_state();
    scene(h, x, cn, dn, rw);
    prefill(st);
    put1("amr", amr); put1("nbbits", nbbits); put1("autoc", autoc); put1("cmpl", cmpl); put1("carry", carry);
    put16("dn", dn, SUBFR); put16("cn", cn, SUBFR); put16("h", h, SUBFR); put16("r", rw, SUBFR);
    put_indices("in_", st);
    Carry = carry;
    ret = acelp_4t64_fx(st, dn, cn, h, rw, (Word16)autoc, code, y, (Word16)nbbits, (Word16)cmpl, (Word16)amr);
    arrow();
    put16("dn", dn, SUBFR); put16("code", code, SUBFR); put16("y", y, SUBFR); put1("ret", ret);
    put1("carry", Carry); put_indices("", st); end_line();
    free(st);
}

static void case_acelp_2t32_1t64(int which)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], code[SUBFR], y[SUBFR];
    Encoder_State_fx *st = new_state();
    scene(h, x, cn, dn, rw);
    prefill(st);
    put16("dn", dn, SUBFR); put16("h", h, SUBFR);
    put_indices("in_", st);
    if (which == 0) acelp_2t32_fx(st, dn, h, code, y);
    else acelp_1t64_fx(st, dn, h, code, y);
    arrow(); put16("code", code, SUBFR); put16("y", y, SUBFR); put_indices("", st); end_line();
    free(st);
}

/* The EVS primary ACELP configurations of (core bit rate, coder type, frame length): the ones whose
 * fixed codebook has a width the search implements. */
static int evs_configuration(Word32 *brate, Word16 *coder_type, Word16 *l_frame, Word16 *i_subfr, Word16 *tc_subfr)
{
    static const int rates[] = {7200, 8000, 9600, 11600, 12150, 12650, 13200, 14200, 15600, 16400, 24400, 32000, 48000};
    static const int tcs[] = {-1, 0, 1, 2, 3, 64, 128, 192};
    for (int attempt = 0; attempt < 200; attempt++) {
        int r = rates[next_random() % 13];
        Word16 lf = (Word16)((next_random() & 1) ? 256 : 320);
        Word16 ct = (Word16)random_range(0, 5);
        Word16 sf = (Word16)(64 * random_range(0, 3));
        Word16 tc = (ct == TRANSITION) ? (Word16)tcs[next_random() % 8] : -1;
        Word16 bits;
        if (lf == 256) bits = FCB_bits_tbl[BIT_ALLOC_IDX_fx(r, ct, sf, TC_SUBFR2IDX_fx(tc))];
        else bits = FCB_bits_16kHz_tbl[BIT_ALLOC_IDX_16KHZ_fx(r, ct, sf, TC_SUBFR2IDX_16KHZ_fx(tc))];
        if (bits == 7 || bits == 12 || bits == 20 || bits == 28 || bits == 36 || bits == 43 || bits == 50 || bits == 62 || bits == 87) {
            *brate = r; *coder_type = ct; *l_frame = lf; *i_subfr = sf; *tc_subfr = tc;
            return 1;
        }
    }
    return 0;
}

static void case_inov_encode(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], code[SUBFR], y2[SUBFR];
    Word16 exc[4 * SUBFR], p_aq[M + 1], xn2[SUBFR], h2[SUBFR];
    Word16 unbits = (Word16)random_range(0, 3), ret;
    Word32 brate = 0;
    Word16 coder_type = -1, l_frame = L_FRAME, last_l_frame = L_FRAME, bwidth = -1, i_subfr, tc_subfr = -1;
    int amr = (int)(next_random() & 1);
    Encoder_State_fx *st = new_state();
    Word16 sharp = (Word16)(next_random() & 1), tilt = (Word16)random_range(0, 20000);
    Word16 pitch = (Word16)random_range(2000, 15000), gain_pit = (Word16)random_range(0, 19660);
    Word16 shift = (Word16)random_range(-2, 3);
    Flag carry = (Flag)(next_random() & 1);
    scene(h, x, cn, dn, rw);
    random_signal(exc, 4 * SUBFR, random_range(200, 8000));
    random_signal(xn2, SUBFR, random_range(200, 6000));
    p_aq[0] = 4096;
    for (int i = 1; i <= M; i++) p_aq[i] = (Word16)random_range(-2400 + 120 * i, 2400 - 120 * i);
    i_subfr = (Word16)(64 * random_range(0, 3));
    if (amr) {
        brate = amrwb_rates[next_random() % 9];
    } else if (!evs_configuration(&brate, &coder_type, &l_frame, &i_subfr, &tc_subfr)) {
        brate = 7200; coder_type = GENERIC; l_frame = 256;
    }
    if (!amr) {
        bwidth = (Word16)random_range(0, 3);
        last_l_frame = (next_random() & 3) ? l_frame : (Word16)((l_frame == 256) ? 320 : 256);
    } else {
        last_l_frame = (next_random() & 7) ? L_FRAME : L_FRAME16k;
    }
    memcpy(h2, h, sizeof(h2));
    prefill(st);
    put1("brate", brate); put1("amr", amr); put1("l_frame", l_frame); put1("last_l_frame", last_l_frame);
    put1("coder_type", coder_type); put1("bwidth", bwidth); put1("sharp", sharp); put1("i_subfr", i_subfr);
    put1("tc_subfr", tc_subfr); put16("p_aq", p_aq, M + 1); put1("gain_pit", gain_pit); put16("cn", cn, SUBFR);
    put16("exc", exc + i_subfr, SUBFR); put16("h2", h2, SUBFR); put1("tilt", tilt); put1("pitch", pitch);
    put16("xn2", xn2, SUBFR); put1("unbits", unbits); put1("shift", shift); put1("carry", carry);
    put_indices("in_", st);
    Carry = carry;
    /* the reference passes the frame's excitation: exc[i_subfr..] is what it reads */
    ret = inov_encode_fx(st, brate, (Word16)amr, l_frame, last_l_frame, coder_type, bwidth, sharp, i_subfr, tc_subfr,
                         p_aq, gain_pit, cn, exc, h2, tilt, pitch, xn2, code, y2, &unbits, shift);
    arrow();
    put16("cn", cn, SUBFR); put16("h2", h2, SUBFR); put16("code", code, SUBFR); put16("y2", y2, SUBFR);
    put1("unbits", unbits); put1("ret", ret); put1("carry", Carry); put_indices("", st); end_line();
    free(st);
}

static void case_interpol4(void)
{
    Word16 x[40];
    int at = random_range(3, 30);
    Word16 frac = (Word16)random_range(0, 3);
    for (int i = 0; i < 40; i++) x[i] = (Word16)random_range(-32768, 32767);
    if (next_random() & 1) random_signal(x, 40, random_range(1000, 32767));
    put16("x", x, 40); put1("at", at); put1("frac", frac);
    arrow(); put1("ret", Interpol_4(&x[at], frac)); end_line();
}

static void case_gain_amr_wb(void)
{
    Word16 h[SUBFR], x[SUBFR], cn[SUBFR], dn[SUBFR], rw[SUBFR], xn[SUBFR], yy1[SUBFR], y2[SUBFR], code[SUBFR];
    Word16 g_corr[10], gain_pit = (Word16)random_range(0, 19660), gain_inov = 0, q_xn = (Word16)random_range(0, 5);
    Word16 clip = (Word16)(next_random() & 1);
    Word32 gain_code = 0, norm_gain_code = 0;
    Word32 brate = amrwb_rates[next_random() % 9];
    Encoder_State_fx *st = new_state();
    int magnitude = random_range(100, 5000);
    random_signal(xn, SUBFR, magnitude);
    random_signal(yy1, SUBFR, magnitude);
    random_signal(y2, SUBFR, random_range(50, 4000));
    random_code(code, random_range(1, 24));
    memset(g_corr, 0, sizeof(g_corr));
    corr_xy1_fx(xn, yy1, g_corr, SUBFR, 0);
    for (int i = 0; i < 4; i++) st->past_qua_en_fx[i] = (Word16)random_range(-20000, 4000);
    prefill(st);
    (void)h; (void)x; (void)cn; (void)dn; (void)rw;
    put16("xn", xn, SUBFR); put1("q_xn", q_xn); put16("yy1", yy1, SUBFR); put16("y2", y2, SUBFR);
    put16("code", code, SUBFR); put1("brate", brate); put1("gain_pit", gain_pit); put16("g_corr", g_corr, 4);
    put1("clip", clip); put16("past", st->past_qua_en_fx, 4);
    put_indices("in_", st);
    gain_enc_amr_wb_fx(st, xn, q_xn, yy1, y2, code, brate, &gain_pit, &gain_code, &gain_inov, &norm_gain_code,
                       g_corr, clip, st->past_qua_en_fx);
    arrow();
    put1("gain_pit", gain_pit); put1("gain_code", gain_code); put1("gain_inov", gain_inov);
    put1("norm_gain_code", norm_gain_code); put16("past", st->past_qua_en_fx, 4);
    put_indices("", st); end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        const char *f = argv[2];
        if (!strcmp(f, "util_toeplitz")) case_util_toeplitz();
        else if (!strcmp(f, "util_weighted")) case_util_weighted();
        else if (!strcmp(f, "util_conv")) case_util_conv();
        else if (!strcmp(f, "util_build_code")) case_util_build_code();
        else if (!strcmp(f, "util_setup_pos")) case_util_setup_pos();
        else if (!strcmp(f, "pulsesign")) case_pulsesign();
        else if (!strcmp(f, "findcandidates")) case_findcandidates();
        else if (!strcmp(f, "hh_corr")) case_hh_corr();
        else if (!strcmp(f, "search4")) case_search4();
        else if (!strcmp(f, "searchx4")) case_searchx4();
        else if (!strcmp(f, "indexing")) case_indexing();
        else if (!strcmp(f, "codearithp")) case_codearithp();
        else if (!strcmp(f, "code43bit")) case_code43bit();
        else if (!strcmp(f, "acelp_4t64")) case_acelp_4t64();
        else if (!strcmp(f, "acelp_2t32")) case_acelp_2t32_1t64(0);
        else if (!strcmp(f, "acelp_1t64")) case_acelp_2t32_1t64(1);
        else if (!strcmp(f, "inov_encode")) case_inov_encode();
        else if (!strcmp(f, "interpol4")) case_interpol4();
        else if (!strcmp(f, "gain_amr_wb")) case_gain_amr_wb();
        else { fprintf(stderr, "unknown function %s\n", f); return 2; }
    }
    return 0;
}
