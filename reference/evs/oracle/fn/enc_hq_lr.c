/* Function-level oracle for the HQ low rate encoder: lib_enc/hq_lr_enc_fx.c (its static helpers
 * included), lib_enc/hq_env_enc_fx.c (encode_envelope_indices_fx) and lib_enc/diffcod_fx.c.
 *
 *   corpus diffcod | envelope | small | small_tran | large | energy | p2a | gain | lr  COUNT SEED
 */
#include "enc_hq_common.h"
#include "../../c-code/lib_enc/hq_lr_enc_fx.c"
#include "../../c-code/lib_enc/hq_env_enc_fx.c"
#include "../../c-code/lib_enc/diffcod_fx.c"

typedef struct
{
    Word16 frame, bands, length, band_width[BANDS_MAX], band_start[BANDS_MAX], band_end[BANDS_MAX];
    Word32 L_qint;
    Word16 eref, bit_alloc_weight, gqlevs, Ngq, p2a_bands, p2a_th, pd_thresh, ld_slope, ni_coef;
} Layout;

static void random_layout(Layout *l, int is_transient, int frame)
{
    int num_bits = random_range(120, 420) * (frame / 160);
    l->frame = (Word16)frame;
    do {
        hq2_core_configure_fx(l->frame, (Word16)num_bits, (Word16)is_transient, &l->bands, &l->length, l->band_width, l->band_start, l->band_end,
                              &l->L_qint, &l->eref, &l->bit_alloc_weight, &l->gqlevs, &l->Ngq, &l->p2a_bands, &l->p2a_th, &l->pd_thresh,
                              &l->ld_slope, &l->ni_coef, 0);
        num_bits = num_bits * 2 / 3;
    } while (l->bands > BANDS_MAX);
}

static void random_spectrum(Word32 *x, const Layout *l)
{
    int style = random_range(0, 3);
    int last = l->band_end[l->bands - 1] + 1;
    for (int b = 0; b < l->bands; b++) {
        int scale = style == 3 ? 40 : random_range(10, 12000) / (1 + b / 3);
        for (int i = l->band_start[b]; i <= l->band_end[b]; i++)
            x[i] = random_range(0, 6) == 0 ? 0 : random_range(-scale, scale) * (i == l->band_start[b] + 1 && style == 1 ? 6 : 1);
    }
    for (int i = last; i < L_FRAME48k; i++) x[i] = 0;
}

static int frame_size(void)
{
    static const int frames[] = {160, 320, 640};
    return frames[random_range(0, 2)];
}

static void case_diffcod(void)
{
    Word16 y[32], difidx[32];
    int n = random_range(2, 32), transient = random_range(0, 1), be_ref = random_range(-40, 40);
    for (int i = 0; i < n; i++) y[i] = (Word16)(be_ref + random_range(-70, 70));
    put1("n", n); put1("be_ref", be_ref); put1("transient", transient); put16("y", y, n);
    memset(difidx, 0, sizeof(difidx));
    diffcod_lrmdct_fx((Word16)n, (Word16)be_ref, y, difidx, (Word16)transient);
    arrow();
    put16("out_y", y, n); put16("difidx", difidx, n);
    end_line();
}

static void case_envelope(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word16 difidx[NB_SFM], lcmode = 0;
    int n = random_range(3, 32), flag_hq2 = random_range(0, 2), transient;
    int numnrmibits = random_range(10, 160), spread = random_range(0, 3);
    /* the transient low rate core (flag 2) is only used for transient frames; the code reads the tables out of range otherwise */
    transient = flag_hq2 == 2 ? 1 : random_range(0, 1);
    difidx[0] = (Word16)random_range(0, 31);
    for (int i = 1; i < n; i++) {
        int v = (spread == 0) ? 15 + random_range(-2, 2) : (spread == 1) ? 15 + random_range(-6, 6) : random_range(0, 31);
        if (spread == 3 && i > 1) v = difidx[i - 1] + random_range(-4, 4);
        difidx[i] = (Word16)(v < 0 ? 0 : v > 31 ? 31 : v);
    }
    put1("n", n); put1("flag_hq2", flag_hq2); put1("transient", transient); put1("numnrmibits", numnrmibits); put16("difidx", difidx, n);
    Word16 bits = encode_envelope_indices_fx(st, (Word16)n, (Word16)numnrmibits, difidx, &lcmode, 0, (Word16)flag_hq2, (Word16)transient);
    Word16 estimated[NB_SFM];
    memcpy(estimated, difidx, sizeof(estimated));
    Word16 packed_bits = encode_envelope_indices_fx(st, (Word16)n, (Word16)numnrmibits, difidx, &lcmode, 1, (Word16)flag_hq2, (Word16)transient);
    arrow();
    put1("bits", bits); put1("lcmode", lcmode); put16("estimated", estimated, n); put1("packed_bits", packed_bits);
    put_indices(st);
    end_line();
    free(st);
}

static void random_energies(Word16 *q, int n)
{
    int style = random_range(0, 3);
    for (int i = 0; i < n; i++) {
        if (style == 0) q[i] = (Word16)random_range(-4, 3);
        else if (style == 1) q[i] = (Word16)random_range(-30, 30);
        else if (style == 2) q[i] = (Word16)(random_range(0, 8) == 0 ? random_range(-256, 255) : random_range(-4, 3));
        else q[i] = (Word16)random_range(-256, 255);
    }
}

static void case_symbols(int kind)
{
    Encoder_State_fx *st = hq_new_state();
    Word16 q[BANDS_MAX], mode = 0;
    int n = random_range(2, 20), transient = random_range(0, 1);
    random_energies(q, n);
    if (kind == 1) for (int i = 0; i < n; i++) if (random_range(0, 3)) q[i] = (Word16)(q[i] % 28);
    put1("n", n); put1("transient", transient); put16("q", q, n);
    Word16 bits, packed;
    if (kind == 0) {
        bits = small_symbol_enc_fx(st, q, (Word16)n, &mode, 0, (Word16)transient);
        packed = bits < 0 ? -1 : small_symbol_enc_fx(st, q, (Word16)n, &mode, 1, (Word16)transient);
    } else if (kind == 1) {
        bits = small_symbol_enc_tran_fx(st, q, (Word16)n, &mode, 0, 1);
        packed = bits < 0 ? -1 : small_symbol_enc_tran_fx(st, q, (Word16)n, &mode, 1, 1);
    } else {
        bits = large_symbol_enc_fx(st, q, (Word16)n, &mode, 0);
        packed = large_symbol_enc_fx(st, q, (Word16)n, &mode, 1);
    }
    arrow();
    put1("bits", bits); put1("mode", mode); put1("packed", packed);
    put_indices(st);
    end_line();
    free(st);
}

static void case_energy(void)
{
    Encoder_State_fx *st = hq_new_state();
    Layout l;
    Word32 x[L_FRAME48k], energy[BANDS_MAX];
    int transient = random_range(0, 3) == 0;
    random_layout(&l, transient, frame_size());
    random_spectrum(x, &l);
    memset(energy, 0, sizeof(energy));
    int last = l.band_end[l.bands - 1] + 1;
    put1("transient", transient); put1("bands", l.bands); put16("band_start", l.band_start, l.bands); put16("band_end", l.band_end, l.bands);
    put1("l_qint", l.L_qint); put1("eref", l.eref); put32("x", x, last);
    Word16 bits = band_energy_quant_fx(st, x, l.band_start, l.band_end, energy, l.bands, l.L_qint, l.eref, (Word16)transient);
    arrow();
    put1("bits", bits); put32("energy", energy, l.bands);
    put_indices(st);
    end_line();
    free(st);
}

static void case_p2a(void)
{
    Encoder_State_fx *st = hq_new_state();
    Layout l;
    Word32 x[L_FRAME48k];
    Word16 flags[BANDS_MAX];
    random_layout(&l, 0, frame_size());
    random_spectrum(x, &l);
    int last = l.band_end[l.bands - 1] + 1;
    int p2a_bands = l.p2a_bands, th = random_range(0, 3) ? l.p2a_th : random_range(-2000, 6000);
    memset(flags, 0, sizeof(flags));
    put1("bands", l.bands); put16("band_start", l.band_start, l.bands); put16("band_end", l.band_end, l.bands);
    put16("band_width", l.band_width, l.bands); put1("p2a_bands", p2a_bands); put1("th", th); put32("x", x, last);
    Word16 ret = p2a_threshold_quant_fx(st, x, l.band_start, l.band_end, l.band_width, l.bands, (Word16)p2a_bands, (Word16)th, flags);
    arrow();
    put1("ret", ret); put16("flags", flags, l.bands);
    put_indices(st);
    /* the peak-to-average ratio of each of the last p2a_bands bands (Q11): the smallest threshold that clears its flag */
    Word16 values[BANDS_MAX];
    int first = l.bands - p2a_bands;
    for (int k = first; k < l.bands; k++) {
        int low = -32768, high = 32767;
        while (low < high) {
            int mid = (low + high) >> 1;
            Encoder_State_fx *probe = hq_new_state();
            Word16 probe_flags[BANDS_MAX];
            p2a_threshold_quant_fx(probe, x, l.band_start, l.band_end, l.band_width, l.bands, (Word16)p2a_bands, (Word16)mid, probe_flags);
            free(probe);
            if (probe_flags[k] == 0) high = mid; else low = mid + 1;
        }
        values[k - first] = (Word16)low;
    }
    put16("p2a_values", values, p2a_bands);
    end_line();
    free(st);
}

static void case_gain(void)
{
    Encoder_State_fx *st = hq_new_state();
    Layout l;
    Word32 ybuf[L_FRAME48k], y2[L_FRAME48k];
    Word16 k_sort[BANDS_MAX];
    random_layout(&l, random_range(0, 3) == 0, frame_size());
    random_spectrum(ybuf, &l);
    int last = l.band_end[l.bands - 1] + 1;
    for (int i = 0; i < L_FRAME48k; i++) y2[i] = i < last ? (Word32)(((long long)ybuf[i] * random_range(60, 140)) / 100) : 0;
    for (int b = 0; b < l.bands; b++) k_sort[b] = (Word16)b;
    for (int b = l.bands - 1; b > 0; b--) { int j = random_range(0, b); Word16 t = k_sort[b]; k_sort[b] = k_sort[j]; k_sort[j] = t; }
    int exp_norm = norm_s(l.gqlevs), gqbits = 14 - exp_norm;
    put1("bands", l.bands); put16("band_start", l.band_start, l.bands); put16("band_end", l.band_end, l.bands); put16("k_sort", k_sort, l.bands);
    put1("l_qint", l.L_qint); put1("ngq", l.Ngq); put1("gqlevs", l.gqlevs); put1("gqbits", gqbits); put32("ybuf", ybuf, last); put32("y2", y2, last);
    mdct_spectrum_fine_gain_enc_fx(st, ybuf, y2, l.band_start, l.band_end, k_sort, l.bands, l.L_qint, l.Ngq, l.gqlevs, (Word16)gqbits);
    arrow();
    put32("out_y2", y2, last);
    put_indices(st);
    end_line();
    free(st);
}

static void case_lr(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word32 x[L_FRAME48k];
    Layout l;
    int frame, transient = random_range(0, 3) == 0;
    Word16 num_bits;
    static const int rates[] = {7200, 8000, 9600, 13200, 16400, 24400, 32000};
    int rate, bwidth;
    /* a frame the low rate core codes: its own configuration (the one the reference makes) has at most BANDS_MAX bands */
    for (;;) {
        Layout probe;
        frame = random_range(0, 1) ? 160 : 320;
        rate = rates[random_range(0, 6)];
        bwidth = frame == 160 ? NB : WB;
        num_bits = (Word16)(rate / 50 - random_range(1, 12));
        hq2_core_configure_fx((Word16)frame, (Word16)(num_bits - 1), (Word16)transient, &probe.bands, &probe.length, probe.band_width,
                              probe.band_start, probe.band_end, &probe.L_qint, &probe.eref, &probe.bit_alloc_weight, &probe.gqlevs, &probe.Ngq,
                              &probe.p2a_bands, &probe.p2a_th, &probe.pd_thresh, &probe.ld_slope, &probe.ni_coef, rate);
        /* a wideband frame reads last_bitalloc_max_band[0..p2a_bands-2], which has two entries */
        if (probe.bands <= BANDS_MAX && probe.bands >= 4 && (frame != 320 || transient || probe.p2a_bands <= 3)) break;
    }
    hq2_core_configure_fx((Word16)frame, (Word16)(num_bits - 1), (Word16)transient, &l.bands, &l.length, l.band_width, l.band_start, l.band_end,
                          &l.L_qint, &l.eref, &l.bit_alloc_weight, &l.gqlevs, &l.Ngq, &l.p2a_bands, &l.p2a_th, &l.pd_thresh, &l.ld_slope, &l.ni_coef, rate);
    random_spectrum(x, &l);
    st->core_brate_fx = rate; st->total_brate_fx = rate; st->bwidth_fx = (Word16)bwidth;
    for (int i = 0; i < 2; i++) st->last_bitalloc_max_band_fx[i] = (Word16)random_range(0, 1);
    for (int i = 0; i < 32; i++) { st->last_ni_gain_fx[i] = random_range(0, 300000); st->last_env_fx[i] = (Word16)random_range(0, 400); }
    st->last_max_pos_pulse_fx = (Word16)random_range(0, 20);
    st->prev_hqswb_clas_fx = (Word16)random_range(0, 2);
    put1("frame", frame); put1("transient", transient); put1("rate", rate); put1("bwidth", bwidth); put1("num_bits", num_bits);
    put16("last_bitalloc", st->last_bitalloc_max_band_fx, 2); put32("last_ni_gain", st->last_ni_gain_fx, 32); put16("last_env", st->last_env_fx, 32);
    put1("last_max_pos_pulse", st->last_max_pos_pulse_fx); put1("prev_hqswb_clas", st->prev_hqswb_clas_fx);
    put32("x", x, frame);
    hq_lr_enc_fx(st, x, (Word16)frame, &num_bits, (Word16)transient);
    arrow();
    put1("out_num_bits", num_bits); put32("out_x", x, frame);
    put16("out_last_bitalloc", st->last_bitalloc_max_band_fx, 2); put32("out_last_ni_gain", st->last_ni_gain_fx, 32); put16("out_last_env", st->last_env_fx, 32);
    put1("out_last_max_pos_pulse", st->last_max_pos_pulse_fx); put1("out_prev_hqswb_clas", st->prev_hqswb_clas_fx);
    put1("out_prev_frm_hfe2", st->prev_frm_hfe2_fx); put1("out_prev_stab_hfe2", st->prev_stab_hfe2_fx);
    put16("out_prev_peak", st->prev_SWB_peak_pos_fx, 4);
    put1("out_mode_count", st->mode_count_fx); put1("out_mode_count1", st->mode_count1_fx); put1("out_hvq_hangover", st->hvq_hangover_fx);
    put_indices(st);
    end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "diffcod")) case_diffcod();
        else if (!strcmp(argv[2], "envelope")) case_envelope();
        else if (!strcmp(argv[2], "small")) case_symbols(0);
        else if (!strcmp(argv[2], "small_tran")) case_symbols(1);
        else if (!strcmp(argv[2], "large")) case_symbols(2);
        else if (!strcmp(argv[2], "energy")) case_energy();
        else if (!strcmp(argv[2], "p2a")) case_p2a();
        else if (!strcmp(argv[2], "gain")) case_gain();
        else if (!strcmp(argv[2], "lr")) case_lr();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
