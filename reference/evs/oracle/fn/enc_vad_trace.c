/* build-flags: -Wl,--wrap=analy_sp -Wl,--wrap=noise_est_pre_fx -Wl,--wrap=wb_vad_fx -Wl,--wrap=dtx_hangover_addition_fx -Wl,--wrap=noise_est_down_fx -Wl,--wrap=long_enr_fx -Wl,--wrap=bw_detect_fx -Wl,--wrap=vad_param_updt_fx -Wl,--wrap=noise_est_fx -Wl,--wrap=multi_harm_fx */
/* Trace of the encoder's signal-analysis functions in a real run.
 *
 *   fn_enc_vad_trace run TRACE_FILE MAX_FRAMES <EVS_cod arguments>
 *
 * Runs the reference encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`,
 * unchanged) over a vector and, for every call of analy_sp, noise_est_pre_fx, wb_vad_fx,
 * dtx_hangover_addition_fx, noise_est_down_fx, long_enr_fx, bw_detect_fx, vad_param_updt_fx,
 * noise_est_fx and multi_harm_fx (link-time wraps, the --wrap flags above), appends one line to
 * TRACE_FILE:
 *
 *     fn=NAME arg.x=v,v ... st.field=v,v ... -> arg.y=v,v ... st.field=v,v ... ret=v
 *
 * the inputs, the state fields the function can touch (every `st->field` its source names, taken
 * from the reference source, so the list is complete by construction) before the call, and the
 * outputs, those fields and the return value after it. The inputs are what the encoder really feeds
 * the function, so a test replaying them stays in the domain the reference was written for.
 * The run stops after MAX_FRAMES frames. The encoder's own console output goes to stdout, unused. */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static FILE *trace;
static long trace_max_frames;

/* -------- printing -------- */

typedef struct {
    const char *name;
    void *pointer;
    int size;
    int count;
    long long low;  /* the range a perturbation draws from (VAD_TRACE_FUZZ), in the field's own units */
    long long high;
} Field;

#define F8(f, lo, hi) { #f, &st->f, 1, 1, lo, hi }
#define F16(f, lo, hi) { #f, &st->f, 2, 1, lo, hi }
#define A16(f, n, lo, hi) { #f, &st->f, 2, n, lo, hi }
#define F32(f, lo, hi) { #f, &st->f, 4, 1, lo, hi }
#define A32(f, n, lo, hi) { #f, &st->f, 4, n, lo, hi }
#define COUNT(table) ((int)(sizeof(table) / sizeof((table)[0])))

/* -------- perturbation --------
 *
 * In an experiment (see above) every input may be replaced by a draw from the range the field is
 * meant to hold: the edges of the range often, a uniform value otherwise, energies log-uniformly. The
 * run so explores states and decisions the conformance inputs never reach, while every input stays
 * inside the domain the reference was written for. */
static int fuzz_on;
static int experiment_active;

static int fuzz_gate(void) { return fuzz_on && experiment_active && next_random() % 5 < 2; }

/* A call is recorded when the run is plain, or when it is the experiment of a fuzzed run. */
static int record_enabled(void) { return !fuzz_on || experiment_active; }


static long long fuzz_draw(long long low, long long high)
{
    unsigned int pick = next_random() % 8;
    if (pick == 0) return low;
    if (pick == 1) return high;
    if (high - low >= 1 << 20) { /* energies and wide counters: log-uniform */
        int bits = 1;
        while (bits < 40 && (1LL << bits) < high - low) bits++;
        long long span = (1LL << (1 + next_random() % (unsigned int)bits)) - 1;
        long long value = low + (long long)(((unsigned long long)next_random() << 20 ^ next_random()) % (unsigned long long)(span + 1));
        return value > high ? high : value;
    }
    return low + (long long)(next_random() % (unsigned int)(high - low + 1));
}

static void fuzz_value(void *pointer, int size, long long low, long long high)
{
    long long value = fuzz_draw(low, high);
    if (size == 1) *(signed char *)pointer = (signed char)value;
    else if (size == 2) *(Word16 *)pointer = (Word16)value;
    else *(Word32 *)pointer = (Word32)value;
}

static void fuzz_array(void *pointer, int size, int count, long long low, long long high)
{
    for (int i = 0; i < count; i++)
        if (fuzz_gate()) fuzz_value((char *)pointer + (size_t)i * size, size, low, high);
}

static void fuzz_fields(const Field *fields, int count)
{
    for (int i = 0; i < count; i++) fuzz_array(fields[i].pointer, fields[i].size, fields[i].count, fields[i].low, fields[i].high);
}

static void fz16(Word16 *p, long long low, long long high) { fuzz_array(p, 2, 1, low, high); }
static void fz16s(Word16 *p, int n, long long low, long long high) { fuzz_array(p, 2, n, low, high); }
static void fz32s(Word32 *p, int n, long long low, long long high) { fuzz_array(p, 4, n, low, high); }

/* The state fields a call can touch, kept so the encoder's own call finds them as the encoder left them. */
static unsigned char *snapshot_fields(const Field *fields, int count)
{
    size_t total = 0;
    for (int i = 0; i < count; i++) total += (size_t)fields[i].size * fields[i].count;
    unsigned char *saved = malloc(total);
    size_t at = 0;
    for (int i = 0; i < count; i++) {
        size_t bytes = (size_t)fields[i].size * fields[i].count;
        memcpy(saved + at, fields[i].pointer, bytes);
        at += bytes;
    }
    return saved;
}

static void restore_fields(const Field *fields, int count, unsigned char *saved)
{
    size_t at = 0;
    for (int i = 0; i < count; i++) {
        size_t bytes = (size_t)fields[i].size * fields[i].count;
        memcpy(fields[i].pointer, saved + at, bytes);
        at += bytes;
    }
    free(saved);
}

static void put_values(FILE *out, const char *name, const void *pointer, int size, int count)
{
    fprintf(out, " %s=", name);
    for (int i = 0; i < count; i++) {
        long long value = size == 1 ? ((const signed char *)pointer)[i]
                        : size == 2 ? ((const Word16 *)pointer)[i]
                                    : ((const Word32 *)pointer)[i];
        fprintf(out, i ? ",%lld" : "%lld", value);
    }
}

static void put_fields(FILE *out, const Field *fields, int count)
{
    for (int i = 0; i < count; i++) {
        char name[128];
        snprintf(name, sizeof name, "st.%s", fields[i].name);
        put_values(out, name, fields[i].pointer, fields[i].size, fields[i].count);
    }
}

static void a16(FILE *out, const char *name, const Word16 *x, int n) { put_values(out, name, x, 2, n); }
static void a32(FILE *out, const char *name, const Word32 *x, int n) { put_values(out, name, x, 4, n); }
static void s16(FILE *out, const char *name, Word16 x) { put_values(out, name, &x, 2, 1); }
static void s32(FILE *out, const char *name, Word32 x) { put_values(out, name, &x, 4, 1); }

/* The record of one call is built in memory: a wrapped function may itself call another wrapped one
 * (noise_est_fx calls multi_harm_fx), whose line must not land in the middle of this one. */
typedef struct {
    FILE *out;
    char *text;
    size_t length;
    int enabled;
} Record;

static void record_begin(Record *record, const char *name)
{
    record->text = NULL;
    record->length = 0;
    record->out = open_memstream(&record->text, &record->length);
    record->enabled = record_enabled();
    fprintf(record->out, "fn=%s", name);
}

static void record_arrow(Record *record) { fprintf(record->out, " ->"); }

static void record_end(Record *record)
{
    fputc('\n', record->out);
    fclose(record->out);
    if (record->enabled) fwrite(record->text, 1, record->length, trace);
    free(record->text);
}

static void frame_limit(void)
{
    if (frame >= trace_max_frames) {
        fflush(trace);
        fclose(trace);
        exit(0);
    }
}


/* -------- wrappers -------- */

#define ENERGY_MAX ((1LL << 26) - 1) /* per band energies in Q_new + QSCALE, a few dozen dB above the noise floor */
#define Q8_MAX 20000                 /* 78 dB in Q8 */

void __real_analy_sp(Word16 *speech, const Word16 Q_new, Word32 *fr_bands, Word32 *lf_E, Word16 *Etot, const Word16 min_band,
                     const Word16 max_band, const Word32 e_min_scaled, Word16 Scale_fac[2], Word32 *Bin_E, Word32 *Bin_E_old,
                     Word32 *PS, Word16 *EspecdB, Word32 *band_energies, Word16 *fft_buff);
static void traced_analy_sp(Word16 *speech, const Word16 Q_new_in, Word32 *fr_bands, Word32 *lf_E, Word16 *Etot, const Word16 min_band_in,
                     const Word16 max_band_in, const Word32 e_min_in, Word16 Scale_fac[2], Word32 *Bin_E, Word32 *Bin_E_old,
                     Word32 *PS, Word16 *EspecdB, Word32 *band_energies, Word16 *fft_buff)
{
    Word16 Q_new = Q_new_in, min_band = min_band_in, max_band = max_band_in;
    Word32 e_min_scaled = e_min_in;
    if (experiment_active) {
        /* the window the analysis reads: scale it, silence it or add noise; the scaling Q_new is any value the encoder can
         * pick, the bands any of the two ranges the bandwidth selects */
        Word16 *window = speech - 32;
        if (fuzz_gate()) {
            unsigned int mode = next_random() % 4;
            for (int i = 0; i < 32 + 352; i++) {
                int v = window[i];
                if (mode == 0) v = 0;
                else if (mode == 1) v = (v * (int)(next_random() % 17)) >> 3;
                else if (mode == 2) v += random_range(-300, 300);
                else v = random_range(-32768, 32767) / (1 + (int)(next_random() % 64));
                window[i] = (Word16)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
            }
        }
        fz16(&Q_new, 2, 16);
        if (fuzz_gate()) { min_band = next_random() & 1; max_band = min_band ? 16 : 19; }
        if (fuzz_gate()) e_min_scaled = (Word32)fuzz_draw(1, 1LL << 20);
    }
    Record r;
    record_begin(&r, "analy_sp");
    a16(r.out, "arg.speech", speech - 32, 32 + 352); /* the analysis reads from 32 samples before the frame */
    s16(r.out, "arg.q_new", Q_new);
    s16(r.out, "arg.min_band", min_band);
    s16(r.out, "arg.max_band", max_band);
    s32(r.out, "arg.e_min_scaled", e_min_scaled);
    s16(r.out, "arg.has_ps", PS != NULL);
    record_arrow(&r);
    __real_analy_sp(speech, Q_new, fr_bands, lf_E, Etot, min_band, max_band, e_min_scaled, Scale_fac, Bin_E, Bin_E_old, PS, EspecdB,
                    band_energies, fft_buff);
    a32(r.out, "arg.fr_bands", fr_bands, 2 * NB_BANDS);
    a32(r.out, "arg.lf_e", lf_E, 2 * VOIC_BINS);
    s16(r.out, "arg.etot", *Etot);
    a16(r.out, "arg.scale_fac", Scale_fac, 2);
    a32(r.out, "arg.bin_e", Bin_E, L_FFT);
    a32(r.out, "arg.bin_e_old", Bin_E_old, L_FFT / 2);
    if (PS != NULL) a32(r.out, "arg.ps", PS, L_FFT / 2);
    a16(r.out, "arg.especdb", EspecdB, L_FFT / 2);
    a32(r.out, "arg.band_energies", band_energies, 2 * NB_BANDS);
    a16(r.out, "arg.fft_buff", fft_buff, 2 * L_FFT);
    record_end(&r);
}

void __real_noise_est_pre_fx(const Word16 Etot, const Word16 ini_frame_fx, Word16 *Etot_l, Word16 *Etot_h, Word16 *Etot_l_lp,
                             Word16 *Etot_last, Word16 *Etot_v_h2, Word16 *sign_dyn_lp, Word16 harm_cor_cnt, Word16 *Etot_lp);
static void traced_noise_est_pre_fx(const Word16 Etot_in, const Word16 ini_frame_in, Word16 *Etot_l, Word16 *Etot_h, Word16 *Etot_l_lp,
                             Word16 *Etot_last, Word16 *Etot_v_h2, Word16 *sign_dyn_lp, Word16 harm_cor_in, Word16 *Etot_lp)
{
    Word16 Etot = Etot_in, ini_frame_fx = ini_frame_in, harm_cor_cnt = harm_cor_in;
    fz16(&Etot, -3000, Q8_MAX);
    fz16(&ini_frame_fx, 0, 400);
    fz16(&harm_cor_cnt, 0, 400);
    fz16(Etot_l, -3000, Q8_MAX);
    fz16(Etot_h, -3000, Q8_MAX);
    fz16(Etot_l_lp, -3000, Q8_MAX);
    fz16(Etot_last, -3000, Q8_MAX);
    fz16(Etot_v_h2, 26, 2500);
    fz16(sign_dyn_lp, 0, 12000);
    fz16(Etot_lp, -3000, Q8_MAX);
    Record r;
    record_begin(&r, "noise_est_pre");
    s16(r.out, "arg.etot", Etot);
    s16(r.out, "arg.ini_frame", ini_frame_fx);
    s16(r.out, "arg.etot_l", *Etot_l);
    s16(r.out, "arg.etot_h", *Etot_h);
    s16(r.out, "arg.etot_l_lp", *Etot_l_lp);
    s16(r.out, "arg.etot_last", *Etot_last);
    s16(r.out, "arg.etot_v_h2", *Etot_v_h2);
    s16(r.out, "arg.sign_dyn_lp", *sign_dyn_lp);
    s16(r.out, "arg.harm_cor_cnt", harm_cor_cnt);
    s16(r.out, "arg.etot_lp", *Etot_lp);
    record_arrow(&r);
    __real_noise_est_pre_fx(Etot, ini_frame_fx, Etot_l, Etot_h, Etot_l_lp, Etot_last, Etot_v_h2, sign_dyn_lp, harm_cor_cnt, Etot_lp);
    s16(r.out, "arg.etot_l", *Etot_l);
    s16(r.out, "arg.etot_h", *Etot_h);
    s16(r.out, "arg.etot_l_lp", *Etot_l_lp);
    s16(r.out, "arg.etot_last", *Etot_last);
    s16(r.out, "arg.etot_v_h2", *Etot_v_h2);
    s16(r.out, "arg.sign_dyn_lp", *sign_dyn_lp);
    s16(r.out, "arg.etot_lp", *Etot_lp);
    record_end(&r);
}

Word16 __real_wb_vad_fx(Encoder_State_fx *st, const Word32 fr_bands[], Word16 *localVAD, Word16 *noisy_speech_HO,
                        Word16 *clean_speech_HO, Word16 *NB_speech_HO, Word16 *snr_sum_he, Word16 *localVAD_HE_SAD,
                        Word8 *flag_noisy_speech_snr, const Word16 Q_new);
static Word16 traced_wb_vad_fx(Encoder_State_fx *st, const Word32 fr_bands[], Word16 *localVAD, Word16 *noisy_speech_HO,
                        Word16 *clean_speech_HO, Word16 *NB_speech_HO, Word16 *snr_sum_he, Word16 *localVAD_HE_SAD,
                        Word8 *flag_noisy_speech_snr, const Word16 Q_new_in)
{
    Field fields[] = {
        F16(input_bwidth_fx, 0, 3), F16(min_band_fx, 0, 1), F16(max_band_fx, 16, 19), F16(lp_speech_fx, 0, 14000),
        F16(lp_noise_fx, 0, 12000), A32(bckr_fx, 20, 0, ENERGY_MAX), A32(enrO_fx, 20, 0, ENERGY_MAX),
        F32(L_snr_sum_vad_fx, 16, 400000), F16(sign_dyn_lp_fx, 0, 12000), F16(Etot_v_h2_fx, 26, 2500),
        F16(nb_active_frames_he1_fx, 0, 3), F16(hangover_cnt_he1_fx, 0, 20), F16(soft_hangover_fx, 0, 9),
        F16(voiced_burst_fx, 0, 12), F16(bcg_flux_fx, 0, 2400), F16(bcg_flux_init_fx, 0, 50), F16(first_noise_updt_fx, 0, 100),
        F16(nb_active_frames_fx, 0, 3), F16(hangover_cnt_fx, 0, 10), F16(last_coder_type_fx, 0, 6),
        F16(last_7k2_coder_type_fx, 0, 6), F16(Opt_SC_VBR_fx, 0, 1), F16(Opt_DTX_ON_fx, 0, 1), F16(vadsnr_fx, 0, 0),
        F16(vadnoise_fx, 0, 0), F16(prim_act_quick_fx, 0, 32767), F16(prim_act_slow_fx, 0, 32767), F16(prim_act_fx, 0, 32767),
        F16(prim_act_quick_he_fx, 0, 32767), F16(prim_act_slow_he_fx, 0, 32767), F16(prim_act_he_fx, 0, 32767),
        F32(L_vad_flag_reg_H_fx, 0, 0x7fffffff), F32(L_vad_flag_reg_L_fx, 0, 0x7fffffff), F32(L_vad_prim_reg_fx, 0, 0x7fffffff),
        F16(vad_flag_cnt_50_fx, 0, 50), F16(vad_prim_cnt_16_fx, 0, 16), F8(flag_noisy_speech_snr, 0, 0)};
    unsigned char *saved = experiment_active ? snapshot_fields(fields, COUNT(fields)) : NULL;
    if (flag_noisy_speech_snr != &st->flag_noisy_speech_snr) { fprintf(stderr, "wb_vad_fx: flag_noisy_speech_snr is not the state's\n"); exit(1); }
    Word16 Q_new = Q_new_in;
    if (experiment_active) {
        /* the fields that are only written stay as they are */
        for (int i = 0; i < COUNT(fields); i++)
            if (!strcmp(fields[i].name, "vadsnr_fx") || !strcmp(fields[i].name, "vadnoise_fx") || !strcmp(fields[i].name, "flag_noisy_speech_snr")) continue;
            else fuzz_array(fields[i].pointer, fields[i].size, fields[i].count, fields[i].low, fields[i].high);
        for (int i = 0; i < 20; i++) if (fuzz_gate() && next_random() % 8 == 0) st->bckr_fx[i] = 0; /* the bckr[i] == 0 branch */
        fz32s((Word32 *)fr_bands, 2 * NB_BANDS, 1, ENERGY_MAX);
        if (fuzz_gate()) {
            /* a spectrum a modest factor above the background, in every band: independent draws make either speech or
             * noise in nearly every band, and the decisions in between (stationarity tracking, hangovers) need this */
            for (int i = 0; i < 2 * NB_BANDS; i++) {
                long long value = (long long)st->bckr_fx[i % NB_BANDS] * (1 + (long long)(next_random() % 10));
                ((Word32 *)fr_bands)[i] = (Word32)(value > ENERGY_MAX ? ENERGY_MAX : value < 1 ? 1 : value);
            }
        }
        if (fuzz_gate()) st->bcg_flux_fx = (Word16)random_range(0, 300); /* a stationarity measure below the frame's SNR sum */
        if (next_random() % 3 == 0) {
            /* background noise well below the long-term speech level, a frame a few dB above the noise: not speech, so the
             * stationarity tracking of the background runs, on either side of its measure and in either phase */
            st->lp_speech_fx = (Word16)random_range(11000, 14000);
            st->lp_noise_fx = (Word16)random_range(0, 3000);
            st->first_noise_updt_fx = (Word16)random_range(1, 100);
            st->bcg_flux_init_fx = (Word16)(next_random() & 1 ? 0 : random_range(0, 50));
            st->hangover_cnt_he1_fx = (Word16)random_range(15, 20);
            st->soft_hangover_fx = 0;
            st->voiced_burst_fx = 0;
            st->bcg_flux_fx = (Word16)random_range(0, 600);
            for (int i = 0; i < 2 * NB_BANDS; i++) {
                long long value = (long long)st->bckr_fx[i % NB_BANDS] * (1 + (long long)(next_random() % 4));
                ((Word32 *)fr_bands)[i] = (Word32)(value > ENERGY_MAX ? ENERGY_MAX : value < 1 ? 1 : value);
            }
            for (int i = 0; i < NB_BANDS; i++) {
                long long value = (long long)st->bckr_fx[i] * (1 + (long long)(next_random() % 4));
                st->enrO_fx[i] = (Word32)(value > ENERGY_MAX ? ENERGY_MAX : value);
            }
        }
        fz16(&Q_new, 0, 20);
    }
    Record r;
    record_begin(&r, "wb_vad");
    put_fields(r.out, fields, COUNT(fields));
    a32(r.out, "arg.fr_bands", fr_bands, 2 * NB_BANDS);
    s16(r.out, "arg.q_new", Q_new);
    record_arrow(&r);
    Word16 flag = __real_wb_vad_fx(st, fr_bands, localVAD, noisy_speech_HO, clean_speech_HO, NB_speech_HO, snr_sum_he,
                                   localVAD_HE_SAD, flag_noisy_speech_snr, Q_new);
    put_fields(r.out, fields, COUNT(fields));
    s16(r.out, "arg.local_vad", *localVAD);
    s16(r.out, "arg.noisy_speech_ho", *noisy_speech_HO);
    s16(r.out, "arg.clean_speech_ho", *clean_speech_HO);
    s16(r.out, "arg.nb_speech_ho", *NB_speech_HO);
    s16(r.out, "arg.snr_sum_he", *snr_sum_he);
    s16(r.out, "arg.local_vad_he_sad", *localVAD_HE_SAD);
    s16(r.out, "ret", flag);
    record_end(&r);
    if (saved != NULL) restore_fields(fields, COUNT(fields), saved);
    return flag;
}

Word16 __real_dtx_hangover_addition_fx(Encoder_State_fx *st, const Word16 localVAD, const Word16 vad_flag, const Word16 lp_snr,
                                       const Word16 cldfb_subtraction, Word16 *vad_hover_flag_ptr);
static Word16 traced_dtx_hangover_addition_fx(Encoder_State_fx *st, const Word16 localVAD_in, const Word16 vad_flag_in,
                                       const Word16 lp_snr_in, const Word16 cldfb_subtraction_in, Word16 *vad_hover_flag_ptr)
{
    Field fields[] = {F16(input_bwidth_fx, 0, 3), F16(prim_act_he_fx, 0, 32767), F16(vad_prim_cnt_16_fx, 0, 16),
                      F16(vad_flag_cnt_50_fx, 0, 50), F16(core_fx, 0, 4), F16(nb_active_frames_fx, 0, 3),
                      F16(hangover_cnt_dtx_fx, 0, 10), F16(hangover_terminate_flag_fx, 0, 1), F16(hangover_cnt_music_fx, 0, 20),
                      F16(Etot_lp_fx, 0, Q8_MAX), F16(hangover_cnt_fx, 0, 10)};
    unsigned char *saved = experiment_active ? snapshot_fields(fields, COUNT(fields)) : NULL;
    Word16 localVAD = localVAD_in, vad_flag = vad_flag_in, lp_snr = lp_snr_in, cldfb_subtraction = cldfb_subtraction_in;
    if (experiment_active) {
        fuzz_fields(fields, COUNT(fields));
        fz16(&localVAD, 0, 1);
        fz16(&vad_flag, 0, 1);
        fz16(&lp_snr, -1000, 15000);
        fz16(&cldfb_subtraction, 0, 10);
        fz16(vad_hover_flag_ptr, 0, 1);
    }
    Record r;
    record_begin(&r, "dtx_hangover_addition");
    put_fields(r.out, fields, COUNT(fields));
    s16(r.out, "arg.local_vad", localVAD);
    s16(r.out, "arg.vad_flag", vad_flag);
    s16(r.out, "arg.lp_snr", lp_snr);
    s16(r.out, "arg.cldfb_subtraction", cldfb_subtraction);
    s16(r.out, "arg.vad_hover_flag", *vad_hover_flag_ptr);
    record_arrow(&r);
    Word16 flag = __real_dtx_hangover_addition_fx(st, localVAD, vad_flag, lp_snr, cldfb_subtraction, vad_hover_flag_ptr);
    put_fields(r.out, fields, COUNT(fields));
    s16(r.out, "arg.vad_hover_flag", *vad_hover_flag_ptr);
    s16(r.out, "ret", flag);
    record_end(&r);
    if (saved != NULL) restore_fields(fields, COUNT(fields), saved);
    return flag;
}

void __real_noise_est_down_fx(const Word32 fr_bands[], Word32 bckr[], Word32 tmpN[], Word32 enr[], const Word16 min_band,
                              const Word16 max_band, Word16 *totalNoise, Word16 Etot, Word16 *Etot_last, Word16 *Etot_v_h2,
                              Word16 Q_new, const Word32 e_min);
static void traced_noise_est_down_fx(const Word32 fr_bands[], Word32 bckr[], Word32 tmpN[], Word32 enr[], const Word16 min_band_in,
                              const Word16 max_band_in, Word16 *totalNoise, Word16 Etot_in, Word16 *Etot_last, Word16 *Etot_v_h2,
                              Word16 Q_new_in, const Word32 e_min_in)
{
    Word16 min_band = min_band_in, max_band = max_band_in, Etot = Etot_in, Q_new = Q_new_in;
    Word32 e_min = e_min_in;
    if (experiment_active) {
        fz32s((Word32 *)fr_bands, 2 * NB_BANDS, 0, ENERGY_MAX);
        fz32s(bckr, NB_BANDS, 0, ENERGY_MAX);
        if (fuzz_gate()) { min_band = next_random() & 1; max_band = min_band ? 16 : 19; }
        fz16(&Etot, -3000, Q8_MAX);
        fz16(Etot_last, -3000, Q8_MAX);
        fz16(Etot_v_h2, 26, 2500);
        fz16(&Q_new, 0, 20);
        if (fuzz_gate()) e_min = (Word32)fuzz_draw(1, 1LL << 20);
    }
    Record r;
    record_begin(&r, "noise_est_down");
    a32(r.out, "arg.fr_bands", fr_bands, 2 * NB_BANDS);
    a32(r.out, "arg.bckr", bckr, NB_BANDS);
    s16(r.out, "arg.min_band", min_band);
    s16(r.out, "arg.max_band", max_band);
    s16(r.out, "arg.etot", Etot);
    s16(r.out, "arg.etot_last", *Etot_last);
    s16(r.out, "arg.etot_v_h2", *Etot_v_h2);
    s16(r.out, "arg.q_new", Q_new);
    s32(r.out, "arg.e_min", e_min);
    record_arrow(&r);
    __real_noise_est_down_fx(fr_bands, bckr, tmpN, enr, min_band, max_band, totalNoise, Etot, Etot_last, Etot_v_h2, Q_new, e_min);
    a32(r.out, "arg.bckr", bckr, NB_BANDS);
    a32(r.out, "arg.tmp_n", tmpN, NB_BANDS);
    a32(r.out, "arg.enr", enr, NB_BANDS);
    s16(r.out, "arg.total_noise", *totalNoise);
    s16(r.out, "arg.etot_last", *Etot_last);
    s16(r.out, "arg.etot_v_h2", *Etot_v_h2);
    record_end(&r);
}

void __real_long_enr_fx(Encoder_State_fx *st, const Word16 Etot, const Word16 localVAD_HE_SAD, Word16 high_lpn_flag);
static void traced_long_enr_fx(Encoder_State_fx *st, const Word16 Etot_in, const Word16 localVAD_HE_SAD_in, Word16 high_lpn_flag_in)
{
    Field fields[] = {F16(ini_frame_fx, 0, 500), F16(lp_noise_fx, 0, 12000), F16(totalNoise_fx, 0, 12000),
                      F16(lp_speech_fx, 0, 14000)};
    unsigned char *saved = experiment_active ? snapshot_fields(fields, COUNT(fields)) : NULL;
    Word16 Etot = Etot_in, localVAD_HE_SAD = localVAD_HE_SAD_in, high_lpn_flag = high_lpn_flag_in;
    if (experiment_active) {
        fuzz_fields(fields, COUNT(fields));
        fz16(&Etot, -3000, Q8_MAX);
        fz16(&localVAD_HE_SAD, 0, 1);
        fz16(&high_lpn_flag, 0, 1);
    }
    Record r;
    record_begin(&r, "long_enr");
    put_fields(r.out, fields, COUNT(fields));
    s16(r.out, "arg.etot", Etot);
    s16(r.out, "arg.local_vad_he_sad", localVAD_HE_SAD);
    s16(r.out, "arg.high_lpn_flag", high_lpn_flag);
    record_arrow(&r);
    __real_long_enr_fx(st, Etot, localVAD_HE_SAD, high_lpn_flag);
    put_fields(r.out, fields, COUNT(fields));
    record_end(&r);
    if (saved != NULL) restore_fields(fields, COUNT(fields), saved);
}

void __real_bw_detect_fx(Encoder_State_fx *st, const Word16 signal_in[], const Word16 localVAD, Word32 *enerBuffer,
                         Word16 *cldfbBuf_Ener_Exp);
static void traced_bw_detect_fx(Encoder_State_fx *st, const Word16 signal_in[], const Word16 localVAD_in, Word32 *enerBuffer,
                         Word16 *cldfbBuf_Ener_Exp)
{
    Field fields[] = {F32(input_Fs_fx, 8000, 48000), F16(lp_noise_fx, 0, 12000), F16(lt_mean_NB_fx, -2000, 8000),
                      F16(lt_mean_WB_fx, -2000, 8000), F16(lt_mean_SWB_fx, -2000, 8000), F16(count_WB_fx, 0, 100),
                      F16(count_SWB_fx, 0, 100), F16(count_FB_fx, 0, 100), F16(last_input_bwidth_fx, 0, 3),
                      F16(input_bwidth_fx, 0, 3), F16(max_bwidth_fx, 0, 3), F16(codec_mode, 1, 2),
                      F32(total_brate_fx, 5900, 128000), F16(rf_mode, 0, 1), F16(bwidth_fx, 0, 3)};
    unsigned char *saved = experiment_active ? snapshot_fields(fields, COUNT(fields)) : NULL;
    Word16 localVAD = localVAD_in;
    if (experiment_active) {
        for (int i = 0; i < COUNT(fields); i++) {
            if (!strcmp(fields[i].name, "input_Fs_fx")) {
                static const Word32 rates[] = {8000, 16000, 32000, 48000};
                if (fuzz_gate()) st->input_Fs_fx = rates[next_random() % 4];
            } else if (!strcmp(fields[i].name, "total_brate_fx")) {
                /* the rates of FrameSizeConfig: the MODE2 branch asserts on any other */
                static const Word32 rates[] = {7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000};
                if (fuzz_gate()) st->total_brate_fx = rates[next_random() % (sizeof(rates) / sizeof(rates[0]))];
            } else fuzz_array(fields[i].pointer, fields[i].size, fields[i].count, fields[i].low, fields[i].high);
        }
        fz16(&localVAD, 0, 1);
        {
            /* the MODE2 branch asserts on a rate FrameSizeConfig does not list (the AMR-WB IO rates are not in it) */
            static const Word32 evs_rates[] = {7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000};
            int listed = 0;
            for (unsigned int i = 0; i < sizeof(evs_rates) / sizeof(evs_rates[0]); i++) listed |= st->total_brate_fx == evs_rates[i];
            if (st->codec_mode != MODE1 && !listed) st->total_brate_fx = evs_rates[next_random() % (sizeof(evs_rates) / sizeof(evs_rates[0]))];
        }
        if (enerBuffer != NULL) {
            /* the energies the encoder passes are non-negative Q31 mantissas with small exponents; on an input
             * rate without CLDFB bands the buffer is not filled at all, so make every entry valid first */
            for (int i = 0; i < CLDFB_NO_CHANNELS_MAX; i++) {
                if (enerBuffer[i] < 0) enerBuffer[i] = 0;
                if (cldfbBuf_Ener_Exp[i] < -25 || cldfbBuf_Ener_Exp[i] > 0) cldfbBuf_Ener_Exp[i] = -(Word16)(next_random() % 26);
            }
            fz32s(enerBuffer, CLDFB_NO_CHANNELS_MAX, 0, 0x7fffffff);
            fz16s(cldfbBuf_Ener_Exp, CLDFB_NO_CHANNELS_MAX, -25, 0);
        }
    }
    Record r;
    record_begin(&r, "bw_detect");
    put_fields(r.out, fields, COUNT(fields));
    if (st->input_Fs_fx > 8000 && enerBuffer == NULL) a16(r.out, "arg.signal_in", signal_in, BWD_TOTAL_WIDTH);
    s16(r.out, "arg.local_vad", localVAD);
    s16(r.out, "arg.has_cldfb", st->cldfbAna_Fx != NULL);
    s16(r.out, "arg.cldfb_scale", st->cldfbAna_Fx != NULL ? st->cldfbAna_Fx->scale : 0);
    s16(r.out, "arg.has_ener", enerBuffer != NULL);
    if (enerBuffer != NULL) {
        a32(r.out, "arg.ener", enerBuffer, CLDFB_NO_CHANNELS_MAX);
        a16(r.out, "arg.ener_exp", cldfbBuf_Ener_Exp, CLDFB_NO_CHANNELS_MAX);
    }
    record_arrow(&r);
    __real_bw_detect_fx(st, signal_in, localVAD, enerBuffer, cldfbBuf_Ener_Exp);
    put_fields(r.out, fields, COUNT(fields));
    record_end(&r);
    if (saved != NULL) restore_fields(fields, COUNT(fields), saved);
}

void __real_vad_param_updt_fx(Encoder_State_fx *st, Word16 pitch[3], Word16 voicing[3], const Word16 old_pitch1,
                              Word16 corr_shift, Word16 vad_flag, const Word16 Az[]);
static void traced_vad_param_updt_fx(Encoder_State_fx *st, Word16 pitch[3], Word16 voicing[3], const Word16 old_pitch1_in,
                              Word16 corr_shift_in, Word16 vad_flag_in, const Word16 Az[])
{
    Field fields[] = {F16(Opt_AMR_WB_fx, 0, 1), F32(core_brate_fx, -1, 128000), F16(Opt_DTX_ON_fx, 0, 1),
                      F16(ini_frame_fx, 0, 10), F16(consec_inactive_fx, 0, 5), F16(spectral_tilt_reset_fx, 0, 1),
                      F16(running_avg_fx, -32768, 32767), F16(ra_deltasum_fx, -32768, 32767), F16(trigger_SID_fx, 0, 1),
                      F16(cng_cnt_fx, 0, 12), F16(cnt_SID_fx, 0, 8), F16(voiced_burst_fx, 0, 12), F16(voicing_old_fx, 0, 0)};
    unsigned char *saved = experiment_active ? snapshot_fields(fields, COUNT(fields)) : NULL;
    Word16 old_pitch1 = old_pitch1_in, corr_shift = corr_shift_in, vad_flag = vad_flag_in;
    if (experiment_active) {
        for (int i = 0; i < COUNT(fields); i++) {
            if (!strcmp(fields[i].name, "core_brate_fx")) {
                static const Word32 rates[] = {-1, 0, 2400, 13200, 7200, 24400};
                if (fuzz_gate()) st->core_brate_fx = rates[next_random() % 6];
            } else if (!strcmp(fields[i].name, "voicing_old_fx")) continue;
            else fuzz_array(fields[i].pointer, fields[i].size, fields[i].count, fields[i].low, fields[i].high);
        }
        fz16s(pitch, 3, 20, 300);
        fz16s(voicing, 3, -3000, 32767);
        fz16(&old_pitch1, 20, 300);
        fz16(&corr_shift, -3000, 3000);
        fz16(&vad_flag, 0, 1);
    }
    Record r;
    record_begin(&r, "vad_param_updt");
    put_fields(r.out, fields, COUNT(fields));
    a16(r.out, "arg.pitch", pitch, 3);
    a16(r.out, "arg.voicing", voicing, 3);
    s16(r.out, "arg.old_pitch1", old_pitch1);
    s16(r.out, "arg.corr_shift", corr_shift);
    s16(r.out, "arg.vad_flag", vad_flag);
    a16(r.out, "arg.az", Az, M + 1);
    record_arrow(&r);
    __real_vad_param_updt_fx(st, pitch, voicing, old_pitch1, corr_shift, vad_flag, Az);
    put_fields(r.out, fields, COUNT(fields));
    record_end(&r);
    if (saved != NULL) restore_fields(fields, COUNT(fields), saved);
}

Word16 __real_multi_harm_fx(const Word16 Bin_E[], Word16 old_S[], Word16 cor_map_LT[], Word16 *multi_harm_limit,
                            const Word32 total_brate, const Word16 bwidth, Word16 *cor_strong_limit, Word16 *st_mean_avr_dyn,
                            Word16 *st_last_sw_dyn, Word16 *cor_map_sum, Word16 *sp_floor);
static Word16 traced_multi_harm_fx(const Word16 Bin_E[], Word16 old_S[], Word16 cor_map_LT[], Word16 *multi_harm_limit,
                            const Word32 total_brate_in, const Word16 bwidth, Word16 *cor_strong_limit, Word16 *st_mean_avr_dyn,
                            Word16 *st_last_sw_dyn, Word16 *cor_map_sum, Word16 *sp_floor)
{
    /* nothing is perturbed here: the arguments are noise_est_fx's own state fields, which its experiment perturbs */
    Word32 total_brate = total_brate_in;
Record r;
    record_begin(&r, "multi_harm");
    a16(r.out, "arg.bin_e", Bin_E, L_FFT / 2);
    a16(r.out, "arg.old_s", old_S, L_FFT / 2);
    a16(r.out, "arg.cor_map_lt", cor_map_LT, L_FFT / 2);
    s16(r.out, "arg.multi_harm_limit", *multi_harm_limit);
    s32(r.out, "arg.total_brate", total_brate);
    s16(r.out, "arg.bwidth", bwidth);
    s16(r.out, "arg.cor_strong_limit", *cor_strong_limit);
    s16(r.out, "arg.mean_avr_dyn", *st_mean_avr_dyn);
    s16(r.out, "arg.last_sw_dyn", *st_last_sw_dyn);
    record_arrow(&r);
    Word16 harm = __real_multi_harm_fx(Bin_E, old_S, cor_map_LT, multi_harm_limit, total_brate, bwidth, cor_strong_limit,
                                       st_mean_avr_dyn, st_last_sw_dyn, cor_map_sum, sp_floor);
    a16(r.out, "arg.old_s", old_S, L_FFT / 2);
    a16(r.out, "arg.cor_map_lt", cor_map_LT, L_FFT / 2);
    s16(r.out, "arg.multi_harm_limit", *multi_harm_limit);
    s16(r.out, "arg.cor_strong_limit", *cor_strong_limit);
    s16(r.out, "arg.mean_avr_dyn", *st_mean_avr_dyn);
    s16(r.out, "arg.last_sw_dyn", *st_last_sw_dyn);
    s16(r.out, "arg.cor_map_sum", *cor_map_sum);
    s16(r.out, "arg.sp_floor", *sp_floor);
    s16(r.out, "ret", harm);
    record_end(&r);
    return harm;
}

void __real_noise_est_fx(Encoder_State_fx *st, const Word32 tmpN[], const Word16 *pit, const Word16 cor[], const Word16 epsP_h[],
                         const Word16 epsP_l[], const Word16 Etot, const Word16 relE, const Word16 corr_shift, const Word32 enr[],
                         Word32 fr_bands[], Word16 *cor_map_sum, Word16 *sp_div, Word16 *Q_sp_div, Word16 *non_staX,
                         Word16 *loc_harm, const Word32 *lf_E, Word16 *st_harm_cor_cnt, const Word16 Etot_l_lp,
                         const Word16 Etot_v_h2, Word16 *bg_cnt, Word16 EspecdB[], Word16 Q_new, const Word32 Le_min_scaled,
                         Word16 *sp_floor);
static void traced_noise_est_fx(Encoder_State_fx *st, const Word32 tmpN[], const Word16 *pit, const Word16 cor[], const Word16 epsP_h[],
                         const Word16 epsP_l[], const Word16 Etot_in, const Word16 relE_in, const Word16 corr_shift_in,
                         const Word32 enr[], Word32 fr_bands[], Word16 *cor_map_sum, Word16 *sp_div, Word16 *Q_sp_div,
                         Word16 *non_staX, Word16 *loc_harm, const Word32 *lf_E, Word16 *st_harm_cor_cnt, const Word16 Etot_l_lp_in,
                         const Word16 Etot_v_h2_in, Word16 *bg_cnt, Word16 EspecdB[], Word16 Q_new_in,
                         const Word32 Le_min_scaled_in, Word16 *sp_floor)
{
    Field fields[] = {
        F16(act_pred_fx, 0, 32767), F16(aEn_fx, 0, 6), A32(ave_enr_fx, 20, 0, ENERGY_MAX), A32(ave_enr2_fx, 20, 0, ENERGY_MAX),
        A32(bckr_fx, 20, 0, ENERGY_MAX), F16(bwidth_fx, 0, 3), A16(cor_map_fx, 128, 0, 32767),
        F16(cor_strong_limit_fx, 0, 1), F16(ener_RAT_fx, 0, 0), F16(epsP_0_2_ad_lp_fx, 0, 32767), F16(epsP_0_2_lp_fx, 0, 32767),
        F16(epsP_2_16_dlp_lp2_fx, -8000, 8000), F16(epsP_2_16_lp_fx, 0, 32767), F16(epsP_2_16_lp2_fx, 0, 32767),
        F16(Etot_l_lp_fx, -3000, Q8_MAX), F16(Etot_lp_fx, -3000, Q8_MAX), F16(Etot_sq_st_est_fx, 0, 30000),
        F16(Etot_st_est_fx, 0, 15000), F16(Etot_v_h2_fx, 26, 2500), F16(first_noise_updt_fx, 0, 100),
        A32(fr_bands1_fx, 20, 0, ENERGY_MAX), A32(fr_bands2_fx, 20, 0, ENERGY_MAX), F16(harm_cor_cnt_fx, 0, 400),
        F16(ini_frame_fx, 0, 400), F16(input_bwidth_fx, 0, 3), F16(last_sw_dyn_fx, 0, 5000), F16(low_tn_track_cnt_fx, 0, 400),
        F16(lt_aEn_zero_fx, 0, 32767), F16(lt_Ellp_dist_fx, -3000, 3000), F16(lt_haco_ev_fx, 0, 32767),
        F16(lt_tn_dist_fx, -3000, 10000), F16(lt_tn_track_fx, 0, 32767), F16(max_band_fx, 16, 19), F16(mean_avr_dyn_fx, 0, 5000),
        F16(min_band_fx, 0, 1), F16(multi_harm_limit_fx, 25088, 30720), F16(noise_char_fx, 0, 20480),
        A16(old_S_fx, 128, 0, 5000), A16(past_log_enr_fx, 15, -500, 3000), F16(pitO_fx, 20, 300), F16(sign_dyn_lp_fx, 0, 12000),
        F32(total_brate_fx, 5900, 128000), F16(totalNoise_fx, -500, 10000), A16(lgBin_E_fx, 128, -9000, 16000),
        F16(bg_cnt_fx, -1, 200)};
    unsigned char *saved = experiment_active ? snapshot_fields(fields, COUNT(fields)) : NULL;
    if (st_harm_cor_cnt != &st->harm_cor_cnt_fx || bg_cnt != &st->bg_cnt_fx || EspecdB != st->lgBin_E_fx ||
        Etot_l_lp_in != st->Etot_l_lp_fx || Etot_v_h2_in != st->Etot_v_h2_fx) {
        fprintf(stderr, "noise_est_fx: a parameter is not the state's own field\n");
        exit(1);
    }
    Word16 Etot = Etot_in, relE = relE_in, corr_shift = corr_shift_in, Q_new = Q_new_in;
    Word32 Le_min_scaled = Le_min_scaled_in;
    if (experiment_active) {
        for (int i = 0; i < COUNT(fields); i++) {
            if (!strcmp(fields[i].name, "ener_RAT_fx")) continue;
            if (!strcmp(fields[i].name, "total_brate_fx")) {
                static const Word32 rates[] = {5900, 6600, 13200, 24400, 32000, 64000, 128000};
                if (fuzz_gate()) st->total_brate_fx = rates[next_random() % 7];
                continue;
            }
            fuzz_array(fields[i].pointer, fields[i].size, fields[i].count, fields[i].low, fields[i].high);
        }
        if (fuzz_gate()) {
            /* piecewise constant log spectrum, with strict minima between the plateaus now and then: the flat parts make the
             * all-zero floor-subtracted segments multi_harm_fx treats separately */
            int i = 0;
            while (i < 128) {
                int length = 1 + (int)(next_random() % 12);
                Word16 level = (Word16)fuzz_draw(-9000, 16000);
                for (int k = 0; k < length && i < 128; k++, i++) st->lgBin_E_fx[i] = level;
                if (next_random() % 2 && i < 128) st->lgBin_E_fx[i++] = (Word16)(level - 1 - (int)(next_random() % 500));
            }
        }
        fz16(&Etot, -3000, Q8_MAX);
        fz16(&relE, -3000, Q8_MAX);
        fz16(&corr_shift, -3000, 3000);
        fz16(&Q_new, 0, 20);
        if (fuzz_gate()) Le_min_scaled = (Word32)fuzz_draw(1, 1LL << 20);
        fz32s((Word32 *)tmpN, NB_BANDS, 1, ENERGY_MAX);
        fz32s((Word32 *)enr, NB_BANDS, 0, ENERGY_MAX);
        fz32s(fr_bands, 2 * NB_BANDS, 1, ENERGY_MAX);
        fz32s((Word32 *)lf_E, 8, 0, ENERGY_MAX);
        fz16s((Word16 *)pit, 3, 20, 300);
        fz16s((Word16 *)cor, 3, -3000, 32767);
        fz16s((Word16 *)epsP_h, M + 1, 0, 32767);
        fz16s((Word16 *)epsP_l, M + 1, 0, 32767);
        if (fuzz_gate() && next_random() % 4 == 0) { ((Word16 *)epsP_h)[16] = 0; ((Word16 *)epsP_l)[16] = 0; } /* the zero denominator */
        if (fuzz_gate() && next_random() % 4 == 0) { ((Word16 *)epsP_h)[2] = 0; ((Word16 *)epsP_l)[2] = 0; }
    }
    Record r;
    record_begin(&r, "noise_est");
    put_fields(r.out, fields, COUNT(fields));
    a32(r.out, "arg.tmp_n", tmpN, NB_BANDS);
    a16(r.out, "arg.pit", pit, 3);
    a16(r.out, "arg.cor", cor, 3);
    a16(r.out, "arg.eps_p_h", epsP_h, M + 1);
    a16(r.out, "arg.eps_p_l", epsP_l, M + 1);
    s16(r.out, "arg.etot", Etot);
    s16(r.out, "arg.rel_e", relE);
    s16(r.out, "arg.corr_shift", corr_shift);
    a32(r.out, "arg.enr", enr, NB_BANDS);
    a32(r.out, "arg.fr_bands", fr_bands, 2 * NB_BANDS);
    a32(r.out, "arg.lf_e", lf_E, 8);
    s16(r.out, "arg.q_new", Q_new);
    s32(r.out, "arg.le_min_scaled", Le_min_scaled);
    record_arrow(&r);
    __real_noise_est_fx(st, tmpN, pit, cor, epsP_h, epsP_l, Etot, relE, corr_shift, enr, fr_bands, cor_map_sum, sp_div, Q_sp_div,
                        non_staX, loc_harm, lf_E, st_harm_cor_cnt, st->Etot_l_lp_fx, st->Etot_v_h2_fx, bg_cnt, EspecdB, Q_new,
                        Le_min_scaled, sp_floor);
    put_fields(r.out, fields, COUNT(fields));
    s16(r.out, "arg.cor_map_sum", *cor_map_sum);
    s16(r.out, "arg.sp_div", *sp_div);
    s16(r.out, "arg.q_sp_div", *Q_sp_div);
    s16(r.out, "arg.non_sta_x", *non_staX);
    s16(r.out, "arg.loc_harm", *loc_harm);
    s16(r.out, "arg.sp_floor", *sp_floor);
    record_end(&r);
    if (saved != NULL) restore_fields(fields, COUNT(fields), saved);
}


/* -------- the wrapped functions -------- */

void __wrap_analy_sp(Word16 *speech, const Word16 Q_new, Word32 *fr_bands, Word32 *lf_E, Word16 *Etot, const Word16 min_band,
                     const Word16 max_band, const Word32 e_min_scaled, Word16 Scale_fac[2], Word32 *Bin_E, Word32 *Bin_E_old,
                     Word32 *PS, Word16 *EspecdB, Word32 *band_energies, Word16 *fft_buff)
{
    frame_limit();
    if (fuzz_on) {
        Word16 window[32 + 352];
        Word32 bands[2 * NB_BANDS], low_bins[2 * VOIC_BINS], bin[L_FFT], bin_old[L_FFT / 2], ps[L_FFT / 2], energies[2 * NB_BANDS];
        Word16 etot, scale_fac[2], especdb[L_FFT / 2], fft[2 * L_FFT];
        memcpy(window, speech - 32, sizeof window);
        experiment_active = 1;
        traced_analy_sp(window + 32, Q_new, bands, low_bins, &etot, min_band, max_band, e_min_scaled, scale_fac, bin, bin_old,
                        PS != NULL && next_random() % 4 ? ps : NULL, especdb, energies, fft);
        experiment_active = 0;
    }
    traced_analy_sp(speech, Q_new, fr_bands, lf_E, Etot, min_band, max_band, e_min_scaled, Scale_fac, Bin_E, Bin_E_old, PS, EspecdB,
                    band_energies, fft_buff);
}

void __wrap_noise_est_pre_fx(const Word16 Etot, const Word16 ini_frame_fx, Word16 *Etot_l, Word16 *Etot_h, Word16 *Etot_l_lp,
                             Word16 *Etot_last, Word16 *Etot_v_h2, Word16 *sign_dyn_lp, Word16 harm_cor_cnt, Word16 *Etot_lp)
{
    frame_limit();
    if (fuzz_on) {
        Word16 l = *Etot_l, h = *Etot_h, l_lp = *Etot_l_lp, last = *Etot_last, v_h2 = *Etot_v_h2, dyn = *sign_dyn_lp, lp = *Etot_lp;
        experiment_active = 1;
        traced_noise_est_pre_fx(Etot, ini_frame_fx, &l, &h, &l_lp, &last, &v_h2, &dyn, harm_cor_cnt, &lp);
        experiment_active = 0;
    }
    traced_noise_est_pre_fx(Etot, ini_frame_fx, Etot_l, Etot_h, Etot_l_lp, Etot_last, Etot_v_h2, sign_dyn_lp, harm_cor_cnt, Etot_lp);
}

Word16 __wrap_wb_vad_fx(Encoder_State_fx *st, const Word32 fr_bands[], Word16 *localVAD, Word16 *noisy_speech_HO,
                        Word16 *clean_speech_HO, Word16 *NB_speech_HO, Word16 *snr_sum_he, Word16 *localVAD_HE_SAD,
                        Word8 *flag_noisy_speech_snr, const Word16 Q_new)
{
    frame_limit();
    if (fuzz_on) {
        Word32 bands[2 * NB_BANDS];
        Word16 local_vad, noisy, clean, nb_ho, snr_sum, he_sad;
        memcpy(bands, fr_bands, sizeof bands);
        experiment_active = 1;
        traced_wb_vad_fx(st, bands, &local_vad, &noisy, &clean, &nb_ho, &snr_sum, &he_sad, flag_noisy_speech_snr, Q_new);
        experiment_active = 0;
    }
    return traced_wb_vad_fx(st, fr_bands, localVAD, noisy_speech_HO, clean_speech_HO, NB_speech_HO, snr_sum_he, localVAD_HE_SAD,
                            flag_noisy_speech_snr, Q_new);
}

Word16 __wrap_dtx_hangover_addition_fx(Encoder_State_fx *st, const Word16 localVAD, const Word16 vad_flag, const Word16 lp_snr,
                                       const Word16 cldfb_subtraction, Word16 *vad_hover_flag_ptr)
{
    frame_limit();
    if (fuzz_on) {
        Word16 hover = *vad_hover_flag_ptr;
        experiment_active = 1;
        traced_dtx_hangover_addition_fx(st, localVAD, vad_flag, lp_snr, cldfb_subtraction, &hover);
        experiment_active = 0;
    }
    return traced_dtx_hangover_addition_fx(st, localVAD, vad_flag, lp_snr, cldfb_subtraction, vad_hover_flag_ptr);
}

void __wrap_noise_est_down_fx(const Word32 fr_bands[], Word32 bckr[], Word32 tmpN[], Word32 enr[], const Word16 min_band,
                              const Word16 max_band, Word16 *totalNoise, Word16 Etot, Word16 *Etot_last, Word16 *Etot_v_h2,
                              Word16 Q_new, const Word32 e_min)
{
    frame_limit();
    if (fuzz_on) {
        Word32 bands[2 * NB_BANDS], noise[NB_BANDS], update[NB_BANDS], average[NB_BANDS];
        Word16 total_noise = *totalNoise, last = *Etot_last, v_h2 = *Etot_v_h2;
        memcpy(bands, fr_bands, sizeof bands);
        memcpy(noise, bckr, sizeof noise);
        experiment_active = 1;
        traced_noise_est_down_fx(bands, noise, update, average, min_band, max_band, &total_noise, Etot, &last, &v_h2, Q_new, e_min);
        experiment_active = 0;
    }
    traced_noise_est_down_fx(fr_bands, bckr, tmpN, enr, min_band, max_band, totalNoise, Etot, Etot_last, Etot_v_h2, Q_new, e_min);
}

void __wrap_long_enr_fx(Encoder_State_fx *st, const Word16 Etot, const Word16 localVAD_HE_SAD, Word16 high_lpn_flag)
{
    frame_limit();
    if (fuzz_on) {
        experiment_active = 1;
        traced_long_enr_fx(st, Etot, localVAD_HE_SAD, high_lpn_flag);
        experiment_active = 0;
    }
    traced_long_enr_fx(st, Etot, localVAD_HE_SAD, high_lpn_flag);
}

void __wrap_bw_detect_fx(Encoder_State_fx *st, const Word16 signal_in[], const Word16 localVAD, Word32 *enerBuffer,
                         Word16 *cldfbBuf_Ener_Exp)
{
    frame_limit();
    if (fuzz_on) {
        Word32 energies[CLDFB_NO_CHANNELS_MAX];
        Word16 exponents[CLDFB_NO_CHANNELS_MAX];
        if (enerBuffer != NULL) {
            memcpy(energies, enerBuffer, sizeof energies);
            memcpy(exponents, cldfbBuf_Ener_Exp, sizeof exponents);
        }
        experiment_active = 1;
        traced_bw_detect_fx(st, signal_in, localVAD, enerBuffer != NULL ? energies : NULL, exponents);
        experiment_active = 0;
    }
    traced_bw_detect_fx(st, signal_in, localVAD, enerBuffer, cldfbBuf_Ener_Exp);
}

void __wrap_vad_param_updt_fx(Encoder_State_fx *st, Word16 pitch[3], Word16 voicing[3], const Word16 old_pitch1,
                              Word16 corr_shift, Word16 vad_flag, const Word16 Az[])
{
    frame_limit();
    if (fuzz_on) {
        Word16 pitches[3], voicings[3];
        memcpy(pitches, pitch, sizeof pitches);
        memcpy(voicings, voicing, sizeof voicings);
        experiment_active = 1;
        traced_vad_param_updt_fx(st, pitches, voicings, old_pitch1, corr_shift, vad_flag, Az);
        experiment_active = 0;
    }
    traced_vad_param_updt_fx(st, pitch, voicing, old_pitch1, corr_shift, vad_flag, Az);
}

Word16 __wrap_multi_harm_fx(const Word16 Bin_E[], Word16 old_S[], Word16 cor_map_LT[], Word16 *multi_harm_limit,
                            const Word32 total_brate, const Word16 bwidth, Word16 *cor_strong_limit, Word16 *st_mean_avr_dyn,
                            Word16 *st_last_sw_dyn, Word16 *cor_map_sum, Word16 *sp_floor)
{
    /* called from noise_est_fx only: its arrays are the state's, which noise_est_fx's experiment restores */
    return traced_multi_harm_fx(Bin_E, old_S, cor_map_LT, multi_harm_limit, total_brate, bwidth, cor_strong_limit, st_mean_avr_dyn,
                                st_last_sw_dyn, cor_map_sum, sp_floor);
}

void __wrap_noise_est_fx(Encoder_State_fx *st, const Word32 tmpN[], const Word16 *pit, const Word16 cor[], const Word16 epsP_h[],
                         const Word16 epsP_l[], const Word16 Etot, const Word16 relE, const Word16 corr_shift, const Word32 enr[],
                         Word32 fr_bands[], Word16 *cor_map_sum, Word16 *sp_div, Word16 *Q_sp_div, Word16 *non_staX,
                         Word16 *loc_harm, const Word32 *lf_E, Word16 *st_harm_cor_cnt, const Word16 Etot_l_lp,
                         const Word16 Etot_v_h2, Word16 *bg_cnt, Word16 EspecdB[], Word16 Q_new, const Word32 Le_min_scaled,
                         Word16 *sp_floor)
{
    frame_limit();
    if (fuzz_on) {
        Word32 update[NB_BANDS], average[NB_BANDS], bands[2 * NB_BANDS], low_bins[2 * VOIC_BINS] = {0};
        Word16 pitches[3], correlations[3], error_high[M + 1], error_low[M + 1];
        Word16 sum, divergence, q_divergence, non_stationarity, harmonic, floor_estimate;
        memcpy(update, tmpN, sizeof update);
        memcpy(average, enr, sizeof average);
        memcpy(bands, fr_bands, sizeof bands);
        memcpy(low_bins, lf_E, 8 * sizeof(Word32));
        memcpy(pitches, pit, sizeof pitches);
        memcpy(correlations, cor, sizeof correlations);
        memcpy(error_high, epsP_h, sizeof error_high);
        memcpy(error_low, epsP_l, sizeof error_low);
        experiment_active = 1;
        traced_noise_est_fx(st, update, pitches, correlations, error_high, error_low, Etot, relE, corr_shift, average, bands, &sum,
                            &divergence, &q_divergence, &non_stationarity, &harmonic, low_bins, st_harm_cor_cnt, Etot_l_lp,
                            Etot_v_h2, bg_cnt, EspecdB, Q_new, Le_min_scaled, &floor_estimate);
        experiment_active = 0;
    }
    traced_noise_est_fx(st, tmpN, pit, cor, epsP_h, epsP_l, Etot, relE, corr_shift, enr, fr_bands, cor_map_sum, sp_div, Q_sp_div,
                        non_staX, loc_harm, lf_E, st_harm_cor_cnt, Etot_l_lp, Etot_v_h2, bg_cnt, EspecdB, Q_new, Le_min_scaled,
                        sp_floor);
}

int main(int argc, char **argv)
{
    if (argc < 8 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run TRACE_FILE MAX_FRAMES EVS_cod-arguments\n");
        return 2;
    }
    trace = fopen(argv[2], "w");
    if (trace == NULL) {
        perror(argv[2]);
        return 2;
    }
    trace_max_frames = atol(argv[3]);
    if (getenv("VAD_TRACE_FUZZ") != NULL) {
        seed_random(getenv("VAD_TRACE_FUZZ"));
        fuzz_on = 1;
    }
    argv[3] = argv[0];
    reference_encoder_main(argc - 3, argv + 3);
    fclose(trace);
    return 0;
}
