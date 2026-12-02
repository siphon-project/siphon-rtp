/* build-flags: -Wl,--wrap=vad_proc -Wl,--wrap=est_energy -Wl,--wrap=subband_FFT -Wl,--wrap=frame_spec_dif_cor_rate -Wl,--wrap=spec_center -Wl,--wrap=ltd_stable -Wl,--wrap=spec_flatness -Wl,--wrap=bg_music_decision -Wl,--wrap=snr_calc -Wl,--wrap=calc_snr_flux -Wl,--wrap=calc_lt_snr -Wl,--wrap=calc_lf_snr -Wl,--wrap=comvad_decision -Wl,--wrap=construct_snr_thresh -Wl,--wrap=update_decision -Wl,--wrap=background_update */
/* Trace of the CLDFB-domain VAD (lib_enc/vad_proc.c and the files it calls) in a real run.
 *
 *   fn_enc_vad2_trace run TRACE_FILE MAX_FRAMES <EVS_cod arguments>
 *
 * Runs the reference encoder (lib_enc/encoder.c, compiled in as `reference_encoder_main`,
 * unchanged) over a vector and, for every call of vad_proc and of the functions it calls that live
 * in another source file (the --wrap flags above), appends one line to TRACE_FILE:
 *
 *     fn=NAME arg.x=v,v ... st.field=v,v ... -> arg.y=v,v ... st.field=v,v ... ret=v
 *
 * the inputs, the whole T_CldfbVadState before the call, and the outputs, the state and the
 * return value after it. The inputs are what the encoder really feeds the function, so a replay
 * stays in the domain the reference was written for. (UpdateState, comvad_hangover and the other
 * file-local functions are proven through vad_proc and comvad_decision.)
 *
 * With VAD2_TRACE_FUZZ=<seed> every call is also run once on a perturbed copy of its inputs and
 * state (drawn from the range each field holds), recorded as its own line, and the real call
 * follows unchanged. A perturbed call that crashes the reference (an assertion, a division by
 * zero) is dropped: that input was outside the domain the reference was written for. */
#include <setjmp.h>
#include <signal.h>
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
static int fuzz_on;
static int in_experiment;
static sigjmp_buf crash_point;

/* ---------------------------------------------------------------- fields */

typedef struct {
    const char *name;
    void *pointer;
    int size;
    int count;
    long long low;
    long long high;
} Field;

#define F16(f, lo, hi) { #f, &st->f, 2, 1, lo, hi }
#define A16(f, n, lo, hi) { #f, &st->f, 2, n, lo, hi }
#define F32(f, lo, hi) { #f, &st->f, 4, 1, lo, hi }
#define A32(f, n, lo, hi) { #f, &st->f, 4, n, lo, hi }
#define COUNT(table) ((int)(sizeof(table) / sizeof((table)[0])))
#define BIG 0x7fffffffLL

/* Every field of T_CldfbVadState, with the range it holds (used when perturbing). */
static int state_fields(T_CldfbVadState *st, Field *fields)
{
    Field table[] = {
        F16(bw_index, 1, 3), A16(sp_center, 4, 0, 6000), A16(ltd_stable_rate, 4, 0, 32767), A16(sfm, 3, 0, 32767),
        A16(f_tonality_rate, 3, 0, 16384), A16(pre_spec_low_dif, 56, 0, 4095), A32(frames_power_32, 56, 0, 1LL << 30),
        A32(frame_sb_energy, 12, 0, 1LL << 30), F32(t_bg_energy, 0, BIG), F16(t_bg_energy_sum.s16Exp, 0, 70),
        F32(t_bg_energy_sum.s32Mantissa, 0, BIG), F16(tbg_energy_count, 1, 64), F16(bg_update_count, 0, 30),
        F32(frame_energy_smooth, 0, BIG), A32(smooth_spec_amp, 60, 0, 1LL << 30), A32(pre_snr, 32, 0, 87241517),
        A32(sb_bg_energy, 12, 0, BIG), F16(continuous_noise_num, 0, 2048), F16(continuous_speech_num, 0, 2048),
        F16(continuous_speech_num2, 0, 2048), F32(fg_energy_est_start, 0, 1), F16(speech_flag, 0, 15),
        F32(lt_noise_sp_center_diff_counter, 1, 128), F32(fg_energy, 0, BIG), F32(bg_energy, 0, BIG),
        F32(lt_bg_highf_eng, 0, 1LL << 22), F32(lt_noise_sp_center_diff_sum, 0, 1LL << 20), F32(lt_snr_org, 0, 1LL << 28),
        F32(l_speech_snr, 0, 1LL << 30), F32(l_silence_snr, 0, 1LL << 30), F32(l_speech_snr_count, 1, 512),
        F32(l_silence_snr_count, 1, 512), F32(lf_snr_smooth, 0, 1LL << 29), F16(frameloop, 0, 1000),
        F16(lt_noise_sp_center0, 0, 5000), F16(lt_noise_sp_center3, 0, 5000), F16(music_background_rate, 0, 32767),
        F16(tonality_rate3, 0, 32767), F16(bg_energy_count, 1, 512), F16(fg_energy_count, 1, 512),
        F16(Q_frames_power_32, 20, 60), F16(scale_spec_low_dif, 0, 30), F16(sb_bg_energy_scale, 20, 80),
        F16(frame_sb_energy_scale, 20, 80), F16(scale_t_bg_energy, 20, 80), F16(frame_energy_smooth_scale, 20, 80),
        F16(bg_energy_scale, 20, 80), F16(fg_energy_scale, 20, 80), F16(updateNumWithSnr, 0, 12), F16(update_count, 0, 1000),
        F16(warm_hang_num, 0, 20), F16(vad_flag_for_bk_update, 0, 1)};
    memcpy(fields, table, sizeof table);
    return COUNT(table);
}

/* ------------------------------------------------------------ perturbation */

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

static int fuzz_gate(void) { return next_random() % 5 < 2; }

static void fuzz_value(void *pointer, int size, long long low, long long high)
{
    long long value = fuzz_draw(low, high);
    if (size == 2) *(Word16 *)pointer = (Word16)value;
    else *(Word32 *)pointer = (Word32)value;
}

static void fuzz_array(void *pointer, int size, int count, long long low, long long high)
{
    for (int i = 0; i < count; i++)
        if (fuzz_gate()) fuzz_value((char *)pointer + (size_t)i * size, size, low, high);
}

static void fuzz_state(T_CldfbVadState *st)
{
    Field fields[64];
    int count = state_fields(st, fields);
    for (int i = 0; i < count; i++) fuzz_array(fields[i].pointer, fields[i].size, fields[i].count, fields[i].low, fields[i].high);
}

static void fz16(Word16 *p, long long low, long long high) { fuzz_array(p, 2, 1, low, high); }
static void fz32(Word32 *p, long long low, long long high) { fuzz_array(p, 4, 1, low, high); }
static void fz32s(Word32 *p, int n, long long low, long long high) { fuzz_array(p, 4, n, low, high); }

/* ------------------------------------------------------------- printing */

static void put_values(FILE *out, const char *name, const void *pointer, int size, int count)
{
    fprintf(out, " %s=", name);
    for (int i = 0; i < count; i++) {
        long long value = size == 2 ? ((const Word16 *)pointer)[i] : ((const Word32 *)pointer)[i];
        fprintf(out, i ? ",%lld" : "%lld", value);
    }
}

static void put_state(FILE *out, T_CldfbVadState *st)
{
    Field fields[64];
    int count = state_fields(st, fields);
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

/* One record is built in memory and written when complete: a perturbed call that crashes leaves
 * no half line, and nested wrapped calls land before the line of the call that made them. */
typedef struct {
    FILE *out;
    char *text;
    size_t length;
} Record;

static void record_begin(Record *record, const char *name)
{
    record->text = NULL;
    record->length = 0;
    record->out = open_memstream(&record->text, &record->length);
    fprintf(record->out, "fn=%s", name);
}

static void record_arrow(Record *record) { fprintf(record->out, " ->"); }

static void record_end(Record *record)
{
    fputc('\n', record->out);
    fclose(record->out);
    fwrite(record->text, 1, record->length, trace);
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

static void crash_handler(int signal_number) { siglongjmp(crash_point, signal_number); }

/* Run `call` as a perturbed experiment: returns 0 when it crashed. */
#define EXPERIMENT(...) do { \
    struct sigaction action = {0}, old_segv, old_fpe, old_abrt; \
    action.sa_handler = crash_handler; \
    sigaction(SIGSEGV, &action, &old_segv); sigaction(SIGFPE, &action, &old_fpe); sigaction(SIGABRT, &action, &old_abrt); \
    in_experiment = 1; \
    if (sigsetjmp(crash_point, 1) == 0) { __VA_ARGS__; } \
    in_experiment = 0; \
    sigaction(SIGSEGV, &old_segv, NULL); sigaction(SIGFPE, &old_fpe, NULL); sigaction(SIGABRT, &old_abrt, NULL); \
} while (0)

#define PERTURBED (fuzz_on && !in_experiment)

/* ------------------------------------------------------------ wrapped functions */

void __real_est_energy(Word32 *enerBuffer, Word16 enerBuffer_exp, Word32 *frame_sb_energy, Word32 *frame_energy2_p, Word32 *HB_Power_p,
                       Word32 *frame_energy_p, Word16 *sb_power_Q, Word16 *frame_energy2_Q, Word16 *HB_Power_Q, Word16 *frame_energy_Q,
                       Word16 *frame_sb_energy_scale, Word32 bandwidth);
static void traced_est_energy(Word32 *enerBuffer, Word16 enerBuffer_exp, Word32 *frame_sb_energy, Word32 *frame_energy2_p, Word32 *HB_Power_p,
                              Word32 *frame_energy_p, Word16 *sb_power_Q, Word16 *frame_energy2_Q, Word16 *HB_Power_Q,
                              Word16 *frame_energy_Q, Word16 *frame_sb_energy_scale, Word32 bandwidth)
{
    Record r;
    record_begin(&r, "est_energy");
    a32(r.out, "arg.ener_buffer", enerBuffer, CLDFB_NO_CHANNELS_MAX);
    s16(r.out, "arg.ener_buffer_exp", enerBuffer_exp);
    s32(r.out, "arg.bandwidth", bandwidth);
    record_arrow(&r);
    __real_est_energy(enerBuffer, enerBuffer_exp, frame_sb_energy, frame_energy2_p, HB_Power_p, frame_energy_p, sb_power_Q, frame_energy2_Q,
                      HB_Power_Q, frame_energy_Q, frame_sb_energy_scale, bandwidth);
    a32(r.out, "arg.frame_sb_energy", frame_sb_energy, BG_ENG_NUM);
    s32(r.out, "arg.frame_energy2", *frame_energy2_p);
    s32(r.out, "arg.hb_power", *HB_Power_p);
    s32(r.out, "arg.frame_energy", *frame_energy_p);
    s16(r.out, "arg.sb_power_q", *sb_power_Q);
    s16(r.out, "arg.frame_energy2_q", *frame_energy2_Q);
    s16(r.out, "arg.hb_power_q", *HB_Power_Q);
    s16(r.out, "arg.frame_energy_q", *frame_energy_Q);
    s16(r.out, "arg.frame_sb_energy_scale", *frame_sb_energy_scale);
    record_end(&r);
}

void __wrap_est_energy(Word32 *enerBuffer, Word16 enerBuffer_exp, Word32 *frame_sb_energy, Word32 *frame_energy2_p, Word32 *HB_Power_p,
                       Word32 *frame_energy_p, Word16 *sb_power_Q, Word16 *frame_energy2_Q, Word16 *HB_Power_Q, Word16 *frame_energy_Q,
                       Word16 *frame_sb_energy_scale, Word32 bandwidth)
{
    if (PERTURBED) {
        Word32 ener[CLDFB_NO_CHANNELS_MAX], sb[BG_ENG_NUM] = {0}, e2, hb, e1;
        Word16 q0, q1, q2, q3, scale;
        memcpy(ener, enerBuffer, sizeof ener);
        fz32s(ener, CLDFB_NO_CHANNELS_MAX, 0, 1LL << 27);
        Word16 exponent = enerBuffer_exp;
        fz16(&exponent, 10, 30);
        Word32 width = bandwidth;
        if (fuzz_gate()) width = random_range(1, 4);
        EXPERIMENT(traced_est_energy(ener, exponent, sb, &e2, &hb, &e1, &q0, &q1, &q2, &q3, &scale, width));
    }
    traced_est_energy(enerBuffer, enerBuffer_exp, frame_sb_energy, frame_energy2_p, HB_Power_p, frame_energy_p, sb_power_Q, frame_energy2_Q,
                      HB_Power_Q, frame_energy_Q, frame_sb_energy_scale, bandwidth);
}

void __real_subband_FFT(Word32 **Sr, Word32 **Si, Word32 *spec_amp, Word32 Offset, Word16 *fftoQ);
static void traced_subband_FFT(Word32 **Sr, Word32 **Si, Word32 *spec_amp, Word32 Offset, Word16 *fftoQ)
{
    Record r;
    record_begin(&r, "subband_fft");
    for (int slot = 0; slot < CLDFB_NO_COL_MAX; slot++) {
        char name[64];
        snprintf(name, sizeof name, "arg.sr%d", slot);
        a32(r.out, name, Sr[slot], 10);
        snprintf(name, sizeof name, "arg.si%d", slot);
        a32(r.out, name, Si[slot], 10);
    }
    s32(r.out, "arg.offset", Offset);
    s16(r.out, "arg.fft_oq", *fftoQ);
    record_arrow(&r);
    __real_subband_FFT(Sr, Si, spec_amp, Offset, fftoQ);
    a32(r.out, "arg.spec_amp", spec_amp, 80);
    s16(r.out, "arg.fft_oq", *fftoQ);
    record_end(&r);
}

void __wrap_subband_FFT(Word32 **Sr, Word32 **Si, Word32 *spec_amp, Word32 Offset, Word16 *fftoQ)
{
    if (PERTURBED) {
        Word32 real[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], imag[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], amp[120];
        Word32 *real_rows[CLDFB_NO_COL_MAX], *imag_rows[CLDFB_NO_COL_MAX];
        for (int slot = 0; slot < CLDFB_NO_COL_MAX; slot++) {
            memcpy(real[slot], Sr[slot], sizeof real[slot]);
            memcpy(imag[slot], Si[slot], sizeof imag[slot]);
            real_rows[slot] = real[slot];
            imag_rows[slot] = imag[slot];
        }
        /* a CLDFB block: all zero, scaled down, or full scale; and the Q the encoder passes */
        unsigned int mode = next_random() % 5;
        long long limit = mode == 0 ? 0 : mode == 1 ? 3000 : mode == 2 ? 1LL << 20 : mode == 3 ? 1LL << 26 : BIG;
        for (int slot = 0; slot < CLDFB_NO_COL_MAX; slot++)
            for (int band = 0; band < 10; band++) {
                real[slot][band] = (Word32)(limit == 0 ? 0 : random_range(-(int)limit, (int)limit));
                imag[slot][band] = (Word32)(limit == 0 ? 0 : random_range(-(int)limit, (int)limit));
            }
        Word16 q = *fftoQ;
        fz16(&q, 5, 30);
        EXPERIMENT(traced_subband_FFT(real_rows, imag_rows, amp, 0, &q));
    }
    traced_subband_FFT(Sr, Si, spec_amp, Offset, fftoQ);
}

void __real_frame_spec_dif_cor_rate(T_CldfbVadState *st, Word32 *spec_amp, Word16 sacle, Word16 f_tonality_rate[3]);
static void traced_frame_spec_dif_cor_rate(T_CldfbVadState *st, Word32 *spec_amp, Word16 sacle, Word16 f_tonality_rate[3])
{
    if (f_tonality_rate != st->f_tonality_rate) { fprintf(stderr, "frame_spec_dif_cor_rate: f_tonality_rate is not the state's\n"); exit(1); }
    Record r;
    record_begin(&r, "frame_spec_dif_cor_rate");
    put_state(r.out, st);
    a32(r.out, "arg.spec_amp", spec_amp, 64);
    s16(r.out, "arg.sacle", sacle);
    record_arrow(&r);
    __real_frame_spec_dif_cor_rate(st, spec_amp, sacle, f_tonality_rate);
    put_state(r.out, st);
    record_end(&r);
}

void __wrap_frame_spec_dif_cor_rate(T_CldfbVadState *st, Word32 *spec_amp, Word16 sacle, Word16 f_tonality_rate[3])
{
    if (PERTURBED) {
        T_CldfbVadState copy = *st;
        Word32 amp[120];
        memcpy(amp, spec_amp, sizeof amp);
        fuzz_state(&copy);
        fz32s(amp, 64, 0, 1LL << 28);
        if (fuzz_gate()) for (int i = 0; i < 64; i++) amp[i] = amp[0]; /* flat: zero difference */
        Word16 scale = sacle;
        fz16(&scale, 5, 40);
        EXPERIMENT(traced_frame_spec_dif_cor_rate(&copy, amp, scale, copy.f_tonality_rate));
    }
    traced_frame_spec_dif_cor_rate(st, spec_amp, sacle, f_tonality_rate);
}

void __real_spec_center(Word32 *sb_power, Word16 *sp_center, Word32 bandwith, Word16 Q_sb_p);
static void traced_spec_center(Word32 *sb_power, Word16 *sp_center, Word32 bandwith, Word16 Q_sb_p)
{
    Record r;
    record_begin(&r, "spec_center");
    a32(r.out, "arg.sb_power", sb_power, 24);
    a16(r.out, "arg.sp_center", sp_center, SP_CENTER_NUM);
    s32(r.out, "arg.bandwith", bandwith);
    s16(r.out, "arg.q_sb_p", Q_sb_p);
    record_arrow(&r);
    __real_spec_center(sb_power, sp_center, bandwith, Q_sb_p);
    a16(r.out, "arg.sp_center", sp_center, SP_CENTER_NUM);
    record_end(&r);
}

void __wrap_spec_center(Word32 *sb_power, Word16 *sp_center, Word32 bandwith, Word16 Q_sb_p)
{
    if (PERTURBED) {
        Word32 power[CLDFB_NO_CHANNELS_MAX];
        Word16 centre[SP_CENTER_NUM];
        memcpy(power, sb_power, sizeof power);
        memcpy(centre, sp_center, sizeof centre);
        unsigned int mode = next_random() % 4;
        long long limit = mode == 0 ? 0 : mode == 1 ? 1000 : mode == 2 ? 1LL << 20 : 1LL << 29;
        for (int i = 0; i < 24; i++) power[i] = (Word32)(limit == 0 ? 0 : random_range(0, (int)limit));
        fuzz_array(centre, 2, SP_CENTER_NUM, 0, 6000);
        Word32 width = bandwith;
        if (fuzz_gate()) width = random_range(1, 4);
        Word16 q = Q_sb_p;
        fz16(&q, 20, 70);
        EXPERIMENT(traced_spec_center(power, centre, width, q));
    }
    traced_spec_center(sb_power, sp_center, bandwith, Q_sb_p);
}

void __real_ltd_stable(T_CldfbVadState *st, Word16 *ltd_stable_rate, Word32 frame_energy, Word16 frameloop, Word16 Q_frames_power);
static void traced_ltd_stable(T_CldfbVadState *st, Word16 *ltd_stable_rate, Word32 frame_energy, Word16 frameloop, Word16 Q_frames_power)
{
    if (ltd_stable_rate != st->ltd_stable_rate) { fprintf(stderr, "ltd_stable: ltd_stable_rate is not the state's\n"); exit(1); }
    Record r;
    record_begin(&r, "ltd_stable");
    put_state(r.out, st);
    s32(r.out, "arg.frame_energy", frame_energy);
    s16(r.out, "arg.frameloop", frameloop);
    s16(r.out, "arg.q_frames_power", Q_frames_power);
    record_arrow(&r);
    __real_ltd_stable(st, ltd_stable_rate, frame_energy, frameloop, Q_frames_power);
    put_state(r.out, st);
    record_end(&r);
}

void __wrap_ltd_stable(T_CldfbVadState *st, Word16 *ltd_stable_rate, Word32 frame_energy, Word16 frameloop, Word16 Q_frames_power)
{
    if (PERTURBED) {
        T_CldfbVadState copy = *st;
        fuzz_state(&copy);
        Word32 energy = frame_energy;
        Word16 loop = frameloop, q = Q_frames_power;
        fz32(&energy, 0, BIG);
        fz16(&loop, 0, 1000);
        fz16(&q, 15, 60);
        if (fuzz_gate()) for (int i = 0; i < POWER_NUM; i++) copy.frames_power_32[i] = copy.frames_power_32[0]; /* constant history */
        EXPERIMENT(traced_ltd_stable(&copy, copy.ltd_stable_rate, energy, loop, q));
    }
    traced_ltd_stable(st, ltd_stable_rate, frame_energy, frameloop, Q_frames_power);
}

void __real_spec_flatness(Word32 *spec_amp, Word32 smooth_spec_amp[], Word16 sSFM[5]);
static void traced_spec_flatness(Word32 *spec_amp, Word32 smooth_spec_amp[], Word16 sSFM[5])
{
    Record r;
    record_begin(&r, "spec_flatness");
    a32(r.out, "arg.spec_amp", spec_amp, MAX_AMP_ID + 1);
    a32(r.out, "arg.smooth_spec_amp", smooth_spec_amp, SPEC_AMP_NUM);
    a16(r.out, "arg.s_sfm", sSFM, SFM_NUM);
    record_arrow(&r);
    __real_spec_flatness(spec_amp, smooth_spec_amp, sSFM);
    a32(r.out, "arg.smooth_spec_amp", smooth_spec_amp, SPEC_AMP_NUM);
    a16(r.out, "arg.s_sfm", sSFM, SFM_NUM);
    record_end(&r);
}

void __wrap_spec_flatness(Word32 *spec_amp, Word32 smooth_spec_amp[], Word16 sSFM[5])
{
    if (PERTURBED) {
        Word32 amp[120], smooth[SPEC_AMP_NUM];
        Word16 sfm[SFM_NUM];
        memcpy(amp, spec_amp, sizeof amp);
        memcpy(smooth, smooth_spec_amp, sizeof smooth);
        memcpy(sfm, sSFM, sizeof sfm);
        unsigned int mode = next_random() % 4;
        long long limit = mode == 0 ? 0 : mode == 1 ? 1000 : mode == 2 ? 1LL << 20 : 1LL << 28;
        for (int i = 0; i <= MAX_AMP_ID; i++) amp[i] = (Word32)(limit == 0 ? 0 : random_range(0, (int)limit));
        if (fuzz_gate()) for (int i = 0; i <= MAX_AMP_ID; i++) amp[i] = amp[5]; /* flat spectrum */
        fz32s(smooth, SPEC_AMP_NUM, 0, 1LL << 28);
        fuzz_array(sfm, 2, SFM_NUM, 0, 32767);
        EXPERIMENT(traced_spec_flatness(amp, smooth, sfm));
    }
    traced_spec_flatness(spec_amp, smooth_spec_amp, sSFM);
}

void __real_bg_music_decision(T_CldfbVadState *st, Word16 *music_backgound_f, Word32 frame_energy, Word16 frame_energy_Q);
static void traced_bg_music_decision(T_CldfbVadState *st, Word16 *music_backgound_f, Word32 frame_energy, Word16 frame_energy_Q)
{
    Record r;
    record_begin(&r, "bg_music_decision");
    put_state(r.out, st);
    s32(r.out, "arg.frame_energy", frame_energy);
    s16(r.out, "arg.frame_energy_q", frame_energy_Q);
    record_arrow(&r);
    __real_bg_music_decision(st, music_backgound_f, frame_energy, frame_energy_Q);
    put_state(r.out, st);
    s16(r.out, "arg.music_backgound_f", *music_backgound_f);
    record_end(&r);
}

void __wrap_bg_music_decision(T_CldfbVadState *st, Word16 *music_backgound_f, Word32 frame_energy, Word16 frame_energy_Q)
{
    if (PERTURBED) {
        T_CldfbVadState copy = *st;
        Word16 flag = 0;
        fuzz_state(&copy);
        if (fuzz_gate()) { /* a tonal, stable, non-flat background */
            copy.f_tonality_rate[1] = (Word16)random_range(9831, 16384);
            copy.ltd_stable_rate[0] = (Word16)random_range(0, 2358);
            copy.sp_center[0] = (Word16)random_range(1229, 6000);
            copy.sfm[0] = (Word16)random_range(0, 24902);
        }
        Word32 energy = frame_energy;
        Word16 q = frame_energy_Q;
        fz32(&energy, 0, BIG);
        fz16(&q, 20, 70);
        EXPERIMENT(traced_bg_music_decision(&copy, &flag, energy, q));
    }
    traced_bg_music_decision(st, music_backgound_f, frame_energy, frame_energy_Q);
}

void __real_snr_calc(T_CldfbVadState *st, Word16 sacle_sbpower, Word32 *snr, Word32 *tsnr, Word32 frame_energy, Word32 bandwith);
static void traced_snr_calc(T_CldfbVadState *st, Word16 sacle_sbpower, Word32 *snr, Word32 *tsnr, Word32 frame_energy, Word32 bandwith)
{
    Record r;
    record_begin(&r, "snr_calc");
    put_state(r.out, st);
    s16(r.out, "arg.sacle_sbpower", sacle_sbpower);
    s32(r.out, "arg.frame_energy", frame_energy);
    s32(r.out, "arg.bandwith", bandwith);
    record_arrow(&r);
    __real_snr_calc(st, sacle_sbpower, snr, tsnr, frame_energy, bandwith);
    put_state(r.out, st);
    s32(r.out, "arg.snr", *snr);
    s32(r.out, "arg.tsnr", *tsnr);
    record_end(&r);
}

void __wrap_snr_calc(T_CldfbVadState *st, Word16 sacle_sbpower, Word32 *snr, Word32 *tsnr, Word32 frame_energy, Word32 bandwith)
{
    if (PERTURBED) {
        T_CldfbVadState copy = *st;
        Word32 a, b;
        fuzz_state(&copy);
        Word16 q = sacle_sbpower;
        Word32 energy = frame_energy, width = bandwith;
        fz16(&q, 20, 70);
        fz32(&energy, 0, BIG);
        if (fuzz_gate()) width = random_range(1, 4);
        if (fuzz_gate()) energy = 0;
        if (fuzz_gate()) copy.t_bg_energy = 0;
        EXPERIMENT(traced_snr_calc(&copy, q, &a, &b, energy, width));
    }
    traced_snr_calc(st, sacle_sbpower, snr, tsnr, frame_energy, bandwith);
}

void __real_calc_snr_flux(Word32 tsnr, Word32 *pre_snr, Word32 *snr_flux);
static void traced_calc_snr_flux(Word32 tsnr, Word32 *pre_snr, Word32 *snr_flux)
{
    Record r;
    record_begin(&r, "calc_snr_flux");
    s32(r.out, "arg.tsnr", tsnr);
    a32(r.out, "arg.pre_snr", pre_snr, PRE_SNR_NUM);
    record_arrow(&r);
    __real_calc_snr_flux(tsnr, pre_snr, snr_flux);
    a32(r.out, "arg.pre_snr", pre_snr, PRE_SNR_NUM);
    s32(r.out, "arg.snr_flux", *snr_flux);
    record_end(&r);
}

void __wrap_calc_snr_flux(Word32 tsnr, Word32 *pre_snr, Word32 *snr_flux)
{
    if (PERTURBED) {
        Word32 history[PRE_SNR_NUM], out;
        memcpy(history, pre_snr, sizeof history);
        fz32s(history, PRE_SNR_NUM, 0, 87241517);
        Word32 value = tsnr;
        fz32(&value, -1000, 200000000);
        EXPERIMENT(traced_calc_snr_flux(value, history, &out));
    }
    traced_calc_snr_flux(tsnr, pre_snr, snr_flux);
}

void __real_calc_lt_snr(T_CldfbVadState *st, Word32 *lt_snr_org, Word32 *lt_snr, Word32 fg_energy, Word16 fg_energy_count, Word32 bg_energy,
                        Word16 bg_energy_count, Word16 bw_index, Word16 lt_noise_sp_center0);
static void traced_calc_lt_snr(T_CldfbVadState *st, Word32 *lt_snr_org, Word32 *lt_snr, Word32 fg_energy, Word16 fg_energy_count,
                               Word32 bg_energy, Word16 bg_energy_count, Word16 bw_index, Word16 lt_noise_sp_center0)
{
    Record r;
    record_begin(&r, "calc_lt_snr");
    put_state(r.out, st);
    s32(r.out, "arg.fg_energy", fg_energy);
    s16(r.out, "arg.fg_energy_count", fg_energy_count);
    s32(r.out, "arg.bg_energy", bg_energy);
    s16(r.out, "arg.bg_energy_count", bg_energy_count);
    s16(r.out, "arg.bw_index", bw_index);
    s16(r.out, "arg.lt_noise_sp_center0", lt_noise_sp_center0);
    record_arrow(&r);
    __real_calc_lt_snr(st, lt_snr_org, lt_snr, fg_energy, fg_energy_count, bg_energy, bg_energy_count, bw_index, lt_noise_sp_center0);
    put_state(r.out, st);
    s32(r.out, "arg.lt_snr_org", *lt_snr_org);
    s32(r.out, "arg.lt_snr", *lt_snr);
    record_end(&r);
}

void __wrap_calc_lt_snr(T_CldfbVadState *st, Word32 *lt_snr_org, Word32 *lt_snr, Word32 fg_energy, Word16 fg_energy_count, Word32 bg_energy,
                        Word16 bg_energy_count, Word16 bw_index, Word16 lt_noise_sp_center0)
{
    if (PERTURBED) {
        T_CldfbVadState copy = *st;
        Word32 a, b;
        fuzz_state(&copy);
        Word32 fg = fg_energy, bg = bg_energy;
        Word16 fgc = fg_energy_count, bgc = bg_energy_count, bw = bw_index, centre = lt_noise_sp_center0;
        fz32(&fg, 0, BIG);
        fz32(&bg, 0, BIG);
        fz16(&fgc, 1, 512);
        fz16(&bgc, 1, 512);
        if (fuzz_gate()) bw = random_range(1, 4);
        fz16(&centre, 0, 5000);
        if (fuzz_gate()) bg = 0; /* the div2 == 0 branch */
        EXPERIMENT(traced_calc_lt_snr(&copy, &a, &b, fg, fgc, bg, bgc, bw, centre));
    }
    traced_calc_lt_snr(st, lt_snr_org, lt_snr, fg_energy, fg_energy_count, bg_energy, bg_energy_count, bw_index, lt_noise_sp_center0);
}

void __real_calc_lf_snr(Word32 *lf_snr_smooth, Word32 *lf_snr, Word32 l_speech_snr, Word32 l_speech_snr_count, Word32 l_silence_snr,
                        Word32 l_silence_snr_count, Word16 fg_energy_count, Word16 bg_energy_count, Word16 bw_index);
static void traced_calc_lf_snr(Word32 *lf_snr_smooth, Word32 *lf_snr, Word32 l_speech_snr, Word32 l_speech_snr_count, Word32 l_silence_snr,
                               Word32 l_silence_snr_count, Word16 fg_energy_count, Word16 bg_energy_count, Word16 bw_index)
{
    Record r;
    record_begin(&r, "calc_lf_snr");
    s32(r.out, "arg.lf_snr_smooth", *lf_snr_smooth);
    s32(r.out, "arg.l_speech_snr", l_speech_snr);
    s32(r.out, "arg.l_speech_snr_count", l_speech_snr_count);
    s32(r.out, "arg.l_silence_snr", l_silence_snr);
    s32(r.out, "arg.l_silence_snr_count", l_silence_snr_count);
    s16(r.out, "arg.fg_energy_count", fg_energy_count);
    s16(r.out, "arg.bg_energy_count", bg_energy_count);
    s16(r.out, "arg.bw_index", bw_index);
    record_arrow(&r);
    __real_calc_lf_snr(lf_snr_smooth, lf_snr, l_speech_snr, l_speech_snr_count, l_silence_snr, l_silence_snr_count, fg_energy_count,
                       bg_energy_count, bw_index);
    s32(r.out, "arg.lf_snr_smooth", *lf_snr_smooth);
    s32(r.out, "arg.lf_snr", *lf_snr);
    record_end(&r);
}

void __wrap_calc_lf_snr(Word32 *lf_snr_smooth, Word32 *lf_snr, Word32 l_speech_snr, Word32 l_speech_snr_count, Word32 l_silence_snr,
                        Word32 l_silence_snr_count, Word16 fg_energy_count, Word16 bg_energy_count, Word16 bw_index)
{
    if (PERTURBED) {
        Word32 smooth = *lf_snr_smooth, out;
        Word32 sp = l_speech_snr, spc = l_speech_snr_count, si = l_silence_snr, sic = l_silence_snr_count;
        Word16 fgc = fg_energy_count, bgc = bg_energy_count, bw = bw_index;
        fz32(&smooth, 0, 1LL << 29);
        fz32(&sp, 0, 1LL << 30);
        fz32(&spc, 1, 512);
        fz32(&si, 0, 1LL << 30);
        fz32(&sic, 1, 512);
        fz16(&fgc, 1, 512);
        fz16(&bgc, 1, 512);
        if (fuzz_gate()) bw = random_range(1, 4);
        EXPERIMENT(traced_calc_lf_snr(&smooth, &out, sp, spc, si, sic, fgc, bgc, bw));
    }
    traced_calc_lf_snr(lf_snr_smooth, lf_snr, l_speech_snr, l_speech_snr_count, l_silence_snr, l_silence_snr_count, fg_energy_count,
                       bg_energy_count, bw_index);
}

Word32 __real_construct_snr_thresh(Word16 sp_center[], Word32 snr_flux, Word32 lt_snr, Word32 l_snr, Word32 continuous_speech_num,
                                   Word16 continuous_noise_num, Word32 fg_energy_est_start, Word16 bw_index);
Word32 __wrap_construct_snr_thresh(Word16 sp_center[], Word32 snr_flux, Word32 lt_snr, Word32 l_snr, Word32 continuous_speech_num,
                                   Word16 continuous_noise_num, Word32 fg_energy_est_start, Word16 bw_index)
{
    if (PERTURBED) {
        Word16 centre[SP_CENTER_NUM], noise = continuous_noise_num, bw = bw_index;
        memcpy(centre, sp_center, sizeof centre);
        Word32 flux = snr_flux, lt = lt_snr, l = l_snr, speech = continuous_speech_num, start = fg_energy_est_start, ignored;
        fuzz_array(centre, 2, SP_CENTER_NUM, 0, 6000);
        fz32(&flux, 0, 200000000);
        fz32(&lt, 0, 100000000);
        fz32(&l, 0, 100000000);
        fz32(&speech, 0, 2048);
        fz16(&noise, 0, 2048);
        fz32(&start, 0, 1);
        if (fuzz_gate()) bw = random_range(0, 4);
        EXPERIMENT(ignored = __real_construct_snr_thresh(centre, flux, lt, l, speech, noise, start, bw));
        (void)ignored;
    }
    Word32 result = __real_construct_snr_thresh(sp_center, snr_flux, lt_snr, l_snr, continuous_speech_num, continuous_noise_num,
                                                fg_energy_est_start, bw_index);
    Record r;
    record_begin(&r, "construct_snr_thresh");
    a16(r.out, "arg.sp_center", sp_center, SP_CENTER_NUM);
    s32(r.out, "arg.snr_flux", snr_flux);
    s32(r.out, "arg.lt_snr", lt_snr);
    s32(r.out, "arg.l_snr", l_snr);
    s32(r.out, "arg.continuous_speech_num", continuous_speech_num);
    s16(r.out, "arg.continuous_noise_num", continuous_noise_num);
    s32(r.out, "arg.fg_energy_est_start", fg_energy_est_start);
    s16(r.out, "arg.bw_index", bw_index);
    record_arrow(&r);
    s32(r.out, "ret", result);
    record_end(&r);
    return result;
}

Word16 __real_comvad_decision(T_CldfbVadState *st, Word32 l_snr, Word32 lt_snr_org, Word32 lt_snr, Word32 snr_flux, Word32 snr, Word32 tsnr,
                              Word32 frame_energy, Word16 music_backgound_f, Word16 frame_energy_Q, Word16 *cldfb_addition, Word16 vada_flag);
static Word16 traced_comvad_decision(T_CldfbVadState *st, Word32 l_snr, Word32 lt_snr_org, Word32 lt_snr, Word32 snr_flux, Word32 snr,
                                     Word32 tsnr, Word32 frame_energy, Word16 music_backgound_f, Word16 frame_energy_Q,
                                     Word16 *cldfb_addition, Word16 vada_flag)
{
    Record r;
    record_begin(&r, "comvad_decision");
    put_state(r.out, st);
    s32(r.out, "arg.l_snr", l_snr);
    s32(r.out, "arg.lt_snr_org", lt_snr_org);
    s32(r.out, "arg.lt_snr", lt_snr);
    s32(r.out, "arg.snr_flux", snr_flux);
    s32(r.out, "arg.snr", snr);
    s32(r.out, "arg.tsnr", tsnr);
    s32(r.out, "arg.frame_energy", frame_energy);
    s16(r.out, "arg.music_backgound_f", music_backgound_f);
    s16(r.out, "arg.frame_energy_q", frame_energy_Q);
    s16(r.out, "arg.vada_flag", vada_flag);
    record_arrow(&r);
    Word16 flag = __real_comvad_decision(st, l_snr, lt_snr_org, lt_snr, snr_flux, snr, tsnr, frame_energy, music_backgound_f, frame_energy_Q,
                                         cldfb_addition, vada_flag);
    put_state(r.out, st);
    s16(r.out, "arg.cldfb_addition", *cldfb_addition);
    s16(r.out, "ret", flag);
    record_end(&r);
    return flag;
}

Word16 __wrap_comvad_decision(T_CldfbVadState *st, Word32 l_snr, Word32 lt_snr_org, Word32 lt_snr, Word32 snr_flux, Word32 snr, Word32 tsnr,
                              Word32 frame_energy, Word16 music_backgound_f, Word16 frame_energy_Q, Word16 *cldfb_addition, Word16 vada_flag)
{
    frame_limit();
    if (PERTURBED) {
        T_CldfbVadState copy = *st;
        Word16 addition;
        fuzz_state(&copy);
        Word32 a = l_snr, b = lt_snr_org, c = lt_snr, d = snr_flux, e = snr, f = tsnr, g = frame_energy;
        Word16 music = music_backgound_f, q = frame_energy_Q, vada = vada_flag;
        fz32(&a, 0, 100000000);
        fz32(&b, 0, 200000000);
        fz32(&c, 0, 70000000);
        fz32(&d, 0, 200000000);
        fz32(&e, 0, 200000000);
        fz32(&f, 0, 400000000);
        fz32(&g, 0, BIG);
        fz16(&music, 0, 1);
        fz16(&q, 20, 70);
        fz16(&vada, 0, 1);
        if (fuzz_gate()) copy.frameloop = (Word16)random_range(26, 1000);
        if (fuzz_gate()) copy.fg_energy_est_start = 1;
        EXPERIMENT(traced_comvad_decision(&copy, a, b, c, d, e, f, g, music, q, &addition, vada));
    }
    return traced_comvad_decision(st, l_snr, lt_snr_org, lt_snr, snr_flux, snr, tsnr, frame_energy, music_backgound_f, frame_energy_Q,
                                  cldfb_addition, vada_flag);
}

Word16 __real_update_decision(T_CldfbVadState *st, Word32 frame_energy, Word32 HB_Power, Word16 frameloop, Word16 bw, Word16 frame_energy_Q,
                              Word16 HB_Power_Q, Word32 snr, Word32 tsnr, Word16 vad_flag, Word16 music_backgound_f);
static Word16 traced_update_decision(T_CldfbVadState *st, Word32 frame_energy, Word32 HB_Power, Word16 frameloop, Word16 bw,
                                     Word16 frame_energy_Q, Word16 HB_Power_Q, Word32 snr, Word32 tsnr, Word16 vad_flag,
                                     Word16 music_backgound_f)
{
    Record r;
    record_begin(&r, "update_decision");
    put_state(r.out, st);
    s32(r.out, "arg.frame_energy", frame_energy);
    s32(r.out, "arg.hb_power", HB_Power);
    s16(r.out, "arg.frameloop", frameloop);
    s16(r.out, "arg.bw", bw);
    s16(r.out, "arg.frame_energy_q", frame_energy_Q);
    s16(r.out, "arg.hb_power_q", HB_Power_Q);
    s32(r.out, "arg.snr", snr);
    s32(r.out, "arg.tsnr", tsnr);
    s16(r.out, "arg.vad_flag", vad_flag);
    s16(r.out, "arg.music_backgound_f", music_backgound_f);
    record_arrow(&r);
    Word16 flag = __real_update_decision(st, frame_energy, HB_Power, frameloop, bw, frame_energy_Q, HB_Power_Q, snr, tsnr, vad_flag,
                                         music_backgound_f);
    put_state(r.out, st);
    s16(r.out, "ret", flag);
    record_end(&r);
    return flag;
}

Word16 __wrap_update_decision(T_CldfbVadState *st, Word32 frame_energy, Word32 HB_Power, Word16 frameloop, Word16 bw, Word16 frame_energy_Q,
                              Word16 HB_Power_Q, Word32 snr, Word32 tsnr, Word16 vad_flag, Word16 music_backgound_f)
{
    if (PERTURBED) {
        T_CldfbVadState copy = *st;
        fuzz_state(&copy);
        Word32 energy = frame_energy, hb = HB_Power, s = snr, t = tsnr;
        Word16 loop = frameloop, width = bw, q = frame_energy_Q, hbq = HB_Power_Q, vad = vad_flag, music = music_backgound_f;
        fz32(&energy, 0, BIG);
        fz32(&hb, 0, BIG);
        fz16(&loop, 0, 1000);
        if (fuzz_gate()) width = random_range(1, 4);
        fz16(&q, 20, 70);
        fz16(&hbq, 10, 50);
        fz32(&s, 0, 200000000);
        fz32(&t, 0, 400000000);
        fz16(&vad, 0, 1);
        fz16(&music, 0, 1);
        if (fuzz_gate()) { /* a quiet, flat, non-tonal frame after the warm-up */
            copy.f_tonality_rate[0] = (Word16)random_range(0, 9000);
            copy.f_tonality_rate[1] = (Word16)random_range(0, 7000);
            copy.sfm[0] = (Word16)random_range(30147, 32767);
            copy.sfm[1] = (Word16)random_range(30474, 32767);
            copy.sfm[2] = (Word16)random_range(31785, 32767);
            copy.ltd_stable_rate[0] = (Word16)random_range(0, 600);
            copy.tonality_rate3 = (Word16)random_range(0, 16000);
        }
        EXPERIMENT(traced_update_decision(&copy, energy, hb, loop, width, q, hbq, s, t, vad, music));
    }
    return traced_update_decision(st, frame_energy, HB_Power, frameloop, bw, frame_energy_Q, HB_Power_Q, snr, tsnr, vad_flag, music_backgound_f);
}

void __real_background_update(T_CldfbVadState *st, Word16 scale, Word32 frame_energy, Word32 update_flag, Word16 music_backgound_f, Word32 snr);
static void traced_background_update(T_CldfbVadState *st, Word16 scale, Word32 frame_energy, Word32 update_flag, Word16 music_backgound_f,
                                     Word32 snr)
{
    Record r;
    record_begin(&r, "background_update");
    put_state(r.out, st);
    s16(r.out, "arg.scale", scale);
    s32(r.out, "arg.frame_energy", frame_energy);
    s32(r.out, "arg.update_flag", update_flag);
    s16(r.out, "arg.music_backgound_f", music_backgound_f);
    s32(r.out, "arg.snr", snr);
    record_arrow(&r);
    __real_background_update(st, scale, frame_energy, update_flag, music_backgound_f, snr);
    put_state(r.out, st);
    record_end(&r);
}

void __wrap_background_update(T_CldfbVadState *st, Word16 scale, Word32 frame_energy, Word32 update_flag, Word16 music_backgound_f, Word32 snr)
{
    if (PERTURBED) {
        T_CldfbVadState copy = *st;
        fuzz_state(&copy);
        Word16 q = scale, music = music_backgound_f;
        Word32 energy = frame_energy, flag = update_flag, s = snr;
        fz16(&q, 20, 70);
        fz32(&energy, 0, BIG);
        fz32(&flag, 0, 1);
        fz16(&music, 0, 1);
        fz32(&s, 0, 200000000);
        if (fuzz_gate()) copy.frameloop = (Word16)random_range(3, 70);
        EXPERIMENT(traced_background_update(&copy, q, energy, flag, music, s));
    }
    traced_background_update(st, scale, frame_energy, update_flag, music_backgound_f, snr);
}

Word16 __real_vad_proc(T_CldfbVadState *vad_st, Word32 realBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX],
                       Word32 imagBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word16 riBuffer_exp, Word16 *cldfb_addition,
                       Word32 enerBuffer[CLDFB_NO_CHANNELS_MAX], Word16 enerBuffer_exp, Word16 numBands, Word16 vada_flag);
Word16 __wrap_vad_proc(T_CldfbVadState *vad_st, Word32 realBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX],
                       Word32 imagBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], Word16 riBuffer_exp, Word16 *cldfb_addition,
                       Word32 enerBuffer[CLDFB_NO_CHANNELS_MAX], Word16 enerBuffer_exp, Word16 numBands, Word16 vada_flag)
{
    frame_limit();
    Record r;
    record_begin(&r, "vad_proc");
    put_state(r.out, vad_st);
    for (int slot = 0; slot < CLDFB_NO_COL_MAX; slot++) {
        char name[64];
        snprintf(name, sizeof name, "arg.real%d", slot);
        a32(r.out, name, realBuffer[slot], 10);
        snprintf(name, sizeof name, "arg.imag%d", slot);
        a32(r.out, name, imagBuffer[slot], 10);
    }
    s16(r.out, "arg.ri_buffer_exp", riBuffer_exp);
    a32(r.out, "arg.ener_buffer", enerBuffer, CLDFB_NO_CHANNELS_MAX);
    s16(r.out, "arg.ener_buffer_exp", enerBuffer_exp);
    s16(r.out, "arg.num_bands", numBands);
    s16(r.out, "arg.vada_flag", vada_flag);
    record_arrow(&r);
    Word16 flag = __real_vad_proc(vad_st, realBuffer, imagBuffer, riBuffer_exp, cldfb_addition, enerBuffer, enerBuffer_exp, numBands, vada_flag);
    put_state(r.out, vad_st);
    s16(r.out, "arg.cldfb_addition", *cldfb_addition);
    s16(r.out, "ret", flag);
    record_end(&r);
    return flag;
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
    if (getenv("VAD2_TRACE_FUZZ") != NULL) {
        seed_random(getenv("VAD2_TRACE_FUZZ"));
        fuzz_on = 1;
    }
    argv[3] = argv[0];
    reference_encoder_main(argc - 3, argv + 3);
    fclose(trace);
    return 0;
}
