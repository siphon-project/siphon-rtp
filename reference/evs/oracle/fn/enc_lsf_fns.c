/* Function-level oracle for the small functions of the LSF quantiser bundle on synthetic in-domain
 * inputs: Unified_weighting_fx (lib_enc/qlpc_stoch.c), FEC_lsf_estim_enc_fx (lib_enc/FEC_enc_fx.c) and
 * gp_clip_test_lsf_fx (lib_enc/gp_clip_fx.c). The captured encoder runs of fn_enc_lsf_capture prove
 * them on what the encoder produces; this adds the corners those runs rarely reach (every sampling
 * rate, both weight tables, every concealment class, the alpha factor of each class).
 *
 *   corpus unified_weighting COUNT SEED | fec_lsf_estim | gp_clip_test_lsf
 */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "options.h"

#define ORDER M

/* An ascending LSF vector (x2.56) with gaps of at least `gap` below `top`. */
static void random_lsf(Word16 *lsf, int top)
{
    int gap = 60, free_room = top - gap * (ORDER + 1);
    int cuts[ORDER + 1];
    for (int i = 0; i < ORDER; i++) cuts[i] = random_range(0, free_room);
    for (int i = 0; i < ORDER; i++)
        for (int j = i + 1; j < ORDER; j++)
            if (cuts[j] < cuts[i]) { int t = cuts[i]; cuts[i] = cuts[j]; cuts[j] = t; }
    for (int i = 0; i < ORDER; i++) lsf[i] = (Word16)(cuts[i] + gap * (i + 1));
}

static void case_unified_weighting(void)
{
    Word32 bins[L_FFT / 2];
    Word16 lsf[ORDER], w[ORDER];
    int mode = random_range(0, 2); /* 0 narrowband, 1 WB 12.8 kHz, 2 16 kHz */
    Word32 sr_core = mode == 2 ? 16000 : 12800;
    Word16 q_ener = (Word16)random_range(0, 14);
    Word16 unvoiced = (Word16)random_range(0, 1);
    int magnitude = random_range(0, 3);
    for (int i = 0; i < L_FFT / 2; i++) {
        Word32 value = (Word32)(next_random() >> random_range(1, 20));
        if (magnitude == 0) value = random_range(-5, 5);
        if (magnitude == 1 && (next_random() & 7) == 0) value = 0;
        bins[i] = value;
    }
    random_lsf(lsf, mode == 2 ? 20400 : 16300);
    memset(w, 0x55, sizeof(w));
    Unified_weighting_fx(bins, q_ener, lsf, w, mode == 0, unvoiced, sr_core, ORDER);
    put32("bins", bins, L_FFT / 2); put1("q_ener", q_ener); put16("lsf", lsf, ORDER);
    put1("narrow_band", mode == 0); put1("unvoiced", unvoiced); put1("sr_core", sr_core);
    arrow();
    put16("w", w, ORDER);
    end_line();
}

static void case_fec_lsf_estim(void)
{
    static Encoder_State_fx state;
    Encoder_State_fx *st = &state;
    Word16 lsf[ORDER];
    static const Word16 classes[] = {UNVOICED_CLAS, UNVOICED_TRANSITION, VOICED_TRANSITION, VOICED_CLAS, ONSET, SIN_ONSET, INACTIVE_CLAS, AUDIO_CLAS};
    static const Word16 coder_types[] = {INACTIVE, UNVOICED, VOICED, GENERIC, TRANSITION, AUDIO};
    memset(st, 0, sizeof(*st));
    Word16 l_frame = random_range(0, 1) ? L_FRAME : L_FRAME16k;
    st->last_coder_type_fx = coder_types[random_range(0, 5)];
    st->clas_fx = classes[random_range(0, 7)];
    st->stab_fac_fx = (Word16)random_range(0, 32767);
    random_lsf(st->lsf_old_fx, l_frame == L_FRAME ? 16300 : 20400);
    random_lsf(st->lsf_adaptive_mean_fx, l_frame == L_FRAME ? 16300 : 20400);
    memset(lsf, 0x55, sizeof(lsf));
    FEC_lsf_estim_enc_fx(st, l_frame, lsf);
    put1("l_frame", l_frame); put1("last_coder_type", st->last_coder_type_fx); put1("clas", st->clas_fx);
    put1("stab_fac", st->stab_fac_fx); put16("lsf_old", st->lsf_old_fx, ORDER);
    put16("lsf_adaptive_mean", st->lsf_adaptive_mean_fx, ORDER);
    arrow();
    put16("lsf", lsf, ORDER);
    end_line();
}

static void case_gp_clip_test_lsf(void)
{
    Word16 lsf[ORDER], mem[6];
    Word16 m = random_range(0, 3) ? 0 : (Word16)random_range(3, ORDER);
    random_lsf(lsf, 16300);
    for (int i = 0; i < 6; i++) mem[i] = (Word16)random_range(0, 400);
    if (random_range(0, 5) == 0) mem[0] = (Word16)random_range(300, 32767);
    put16("lsf", lsf, ORDER); put16("mem", mem, 6); put1("m", m);
    gp_clip_test_lsf_fx(lsf, mem, m);
    arrow();
    put16("mem_out", mem, 6);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    const char *function = argv[2];
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(function, "unified_weighting")) case_unified_weighting();
        else if (!strcmp(function, "fec_lsf_estim")) case_fec_lsf_estim();
        else if (!strcmp(function, "gp_clip_test_lsf")) case_gp_clip_test_lsf();
        else { fprintf(stderr, "unknown function %s\n", function); return 2; }
    }
    return 0;
}
