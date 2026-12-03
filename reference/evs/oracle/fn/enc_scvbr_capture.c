/* build-flags: -Wl,--wrap=encod_nelp_fx -Wl,--wrap=nelp_encoder_fx -Wl,--wrap=encod_ppp_fx -Wl,--wrap=ppp_voiced_encoder_fx -Wl,--wrap=ppp_quarter_encoder_fx -Wl,--wrap=set_ppp_mode_fx */
/* Captures the calls the encoder makes to the SC-VBR coders (the NELP and PPP frame coders, the NELP
 * gain coder, the voiced PPP encoder, the quarter-rate PPP quantiser and the PPP mode decision) from
 * a real run of the unchanged reference encoder (lib_enc/encoder.c, compiled in as
 * `reference_encoder_main`), so the Rust ports are proven on inputs and states the encoder
 * actually produces.
 *
 *   fn_enc_scvbr_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is one of encod_nelp, nelp, encod_ppp, voiced, quarter, ppp_mode. With the suffix `_mut`
 * (every one but quarter) the recorded call runs on a state and arguments the capture first mutates
 * pseudo-randomly in the fields the function's decisions read (the SNR threshold, the rate control and
 * QQF modes, the pitch lag history, the previous coding types, the band, the sampling rate of the
 * input, the signal level, ...), reaching the branches the 5.9 kbit/s conformance inputs do not; the
 * encoder's own flow then continues from the unmutated state, so the mutation never feeds back. Every
 * STRIDE-th call is
 * recorded up to MAX_RECORDS records, one line each, `inputs -> outputs` in the format of harness.h:
 * the whole encoder state before (` in.`) and after (` st.`) the call and every buffer and
 * prototype it reads and writes. The encoder's own console output is discarded. */
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static int capture_mutate = 0;
static unsigned long long mutate_state = 88172645463325252ULL;
static unsigned mrand(void)
{
    mutate_state = mutate_state * 6364136223846793005ULL + 1442695040888963407ULL;
    return (unsigned)(mutate_state >> 33);
}
static int mrange(int low, int high) { return low + (int)(mrand() % (unsigned)(high - low + 1)); }
static void *snapshot(const void *source, size_t size)
{
    void *copy = malloc(size);
    memcpy(copy, source, size);
    return copy;
}
static void restore(void *destination, void *copy, size_t size)
{
    memcpy(destination, copy, size);
    free(copy);
}

static const char *capture_function;
static long capture_stride = 1, capture_max = 0, capture_calls = 0, capture_records = 0;
static int capture_stdout = -1, capture_null = -1;

static void out_begin(void) { fflush(stdout); dup2(capture_stdout, 1); }
static void out_end(void) { fflush(stdout); dup2(capture_null, 1); }

static int wanted(const char *name)
{
    int record;
    if (strcmp(capture_function, name)) return 0;
    record = capture_calls % capture_stride == 0;
    capture_calls++;
    return record && capture_records < capture_max;
}

static void finished(void)
{
    if (++capture_records >= capture_max) { fflush(stdout); exit(0); }
}

#define BEFORE_START                                                                              \
    char *before_text = NULL;                                                                     \
    size_t before_length = 0;                                                                     \
    FILE *before_saved = stdout;                                                                  \
    FILE *before_memory = open_memstream(&before_text, &before_length);                           \
    fflush(stdout);                                                                               \
    stdout = before_memory;
#define BEFORE_END                                                                                \
    fflush(stdout);                                                                               \
    fclose(before_memory);                                                                        \
    stdout = before_saved;
#define EMIT_BEFORE                                                                               \
    out_begin();                                                                                  \
    fputs(before_text, stdout);                                                                   \
    free(before_text);

#define EXC_HIST L_EXC_MEM
#define BWE_HIST (PIT16k_MAX * 2)
#define BWE_LEN 640

static void put_dtfs(const char *prefix, const DTFS_STRUCTURE_FX *x)
{
    char name[64];
    snprintf(name, sizeof name, "%s_a", prefix); put16(name, x->a_fx, MAXLAG_WI);
    snprintf(name, sizeof name, "%s_b", prefix); put16(name, x->b_fx, MAXLAG_WI);
    Word16 s[7] = {x->lag_fx, x->nH_fx, x->nH_4kHz_fx, x->upper_cut_off_freq_of_interest_fx,
                   x->upper_cut_off_freq_fx, x->Fs_fx, x->Q};
    snprintf(name, sizeof name, "%s_s", prefix); put16(name, s, 7);
}

/* The ten gain segments of a NELP frame at levels far apart (up to 54 dB between neighbours), so that the
 * variation of the gains saturates the smoothing of the gain memory */
static void mutate_segment_levels(Word16 *signal)
{
    int limit = mrand() % 3 == 0 ? 1 : (mrand() & 1 ? 2 : 9);
    for (int segment = 0; segment < 10; segment++) {
        int shift_down = mrand() % 3 == 0 ? mrange(0, limit) : 0;
        int end = segment == 9 ? L_FRAME : (segment + 1) * 25;
        for (int i = segment * 25; i < end; i++) signal[i] = (Word16)(signal[i] >> shift_down);
    }
}

/* The state the voiced PPP encoder's decisions read: the quantisation modes and thresholds of the
 * average rate control, the SNR, the pattern counter, the previous coding type, the band and the lag
 * of the previous frame (within and a little outside the range PPP accepts) and the signal level. */
static void mutate_ppp_state(Encoder_State_fx *st, Word16 delay, Word16 *residual)
{
    static const Word16 thresholds[] = {6000, 12000, 17152, 18048, 24000};
    static const Word16 types[] = {VOICED, GENERIC, UNVOICED, TRANSITION};
    int lag = delay + mrange(-15, 15);
    /* half of the calls keep what the early bump-ups (a second quarter frame without the QQF mode, the
     * lag range, a previous unvoiced frame, the pattern counter) test, so that the closed-loop decisions
     * after them are reached too */
    int gentle = mrand() & 1;
    st->mode_QQF_fx = (Word16)(gentle ? 1 : (mrand() & 1));
    if (mrand() % 3 == 0) st->rate_control_fx = 1;
    else if (mrand() & 1) st->rate_control_fx = 0;
    st->SNR_THLD_fx = thresholds[mrand() % 5];
    st->vadsnr_fx = (Word16)mrange(0, 16000);
    st->Q_to_F_fx = (Word16)(!gentle && mrand() % 4 == 0);
    st->pattern_m_fx = (Word16)mrange(0, 700);
    st->patterncount_fx = (Word16)mrange(0, 1200);
    if (!gentle && (mrand() & 1)) st->last_coder_type_raw_fx = types[mrand() % 4];
    if (!gentle && mrand() % 3 == 0) st->bwidth_fx = (Word16)(mrand() & 1 ? NB : WB);
    if (lag < 19) lag = 19;
    if (!gentle) st->old_pitch_buf_fx[2 * NB_SUBFR - 1] = (Word16)(lag << 6);
    st->set_ppp_generic_fx = (Word16)(mrand() & 1);
    /* the energy of the previous prototype the closed-loop decisions compare the new one with */
    if (mrand() % 2 == 0) {
        int shift = mrange(-4, 5);
        st->prev_cw_en_fx = shift < 0 ? L_shl(st->prev_cw_en_fx, -shift) : L_shr(st->prev_cw_en_fx, shift);
    }
    if (mrand() % 2 == 0) st->rate_control_fx = 1;
    if (mrand() % 4 == 0) {
        int shift = mrange(1, 5);
        for (int i = 0; i < L_FRAME; i++) residual[i] = (Word16)(residual[i] >> shift);
    }
}

/* the buffers a SC-VBR frame coder reads (12.8 kHz frames, 4 subframes) */
static void put_frame_inputs(const Encoder_State_fx *st, const LPD_state *mem, const Word16 *speech, const Word16 *Aw,
                             const Word16 *Aq, const Word16 *res, const Word16 *exc, const Word16 *bwe_exc,
                             Word16 shift, Word16 Q_new)
{
    put1("l_frame", st->L_frame_fx);
    put1("mem_is_lpdmem", mem == &st->LPDmem);
    put16("speech", speech - M, M + L_FRAME);
    put16("aw", Aw, 4 * (M + 1));
    put16("aq", Aq, 4 * (M + 1));
    put16("res", res, L_FRAME);
    put16("exc", exc - EXC_HIST, EXC_HIST + L_FRAME + 1);
    put16("bwe_exc", bwe_exc - BWE_HIST, BWE_HIST + BWE_LEN);
    put1("shift", shift);
    put1("q_new", Q_new);
}

static void put_frame_outputs(const Word16 *res, const Word16 *syn, const Word16 *exc, const Word16 *exc2,
                              const Word16 *bwe_exc, const Word16 *pitch_buf, const Word16 *voice_factors)
{
    put16("res", res, L_FRAME);
    put16("syn", syn, L_FRAME);
    put16("exc", exc - EXC_HIST, EXC_HIST + L_FRAME + 1);
    put16("exc2", exc2, L_FRAME);
    put16("bwe_exc", bwe_exc - BWE_HIST, BWE_HIST + BWE_LEN);
    put16("pitch_buf", pitch_buf, 4);
    put16("voice_factors", voice_factors, NB_SUBFR16k);
}

/* A state, kept to restore after the mutated call that was recorded: the encoder goes on with the
 * unmutated one. */
#define SAVE_STATE(st) void *saved_state = (record && capture_mutate) ? snapshot(st, sizeof(Encoder_State_fx)) : NULL
#define MUTATING (record && capture_mutate)

void __real_encod_nelp_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 *speech_fx, const Word16 Aw_fx[], const Word16 Aq_fx[], Word16 *res_fx, Word16 *synth_fx, Word16 *tmp_noise_fx, Word16 *exc_fx, Word16 *exc2_fx, Word16 *pitch_buf_fx, Word16 *voice_factors_fx, Word16 *bwe_exc_fx, Word16 Q_new, Word16 shift);
void __wrap_encod_nelp_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 *speech_fx, const Word16 Aw_fx[], const Word16 Aq_fx[], Word16 *res_fx, Word16 *synth_fx, Word16 *tmp_noise_fx, Word16 *exc_fx, Word16 *exc2_fx, Word16 *pitch_buf_fx, Word16 *voice_factors_fx, Word16 *bwe_exc_fx, Word16 Q_new, Word16 shift)
{
    int record = wanted("encod_nelp");
    SAVE_STATE(st_fx);
    Word16 *saved_res = MUTATING ? snapshot(res_fx, L_FRAME * 2) : NULL;
    Word16 *saved_synth = MUTATING ? snapshot(synth_fx, L_FRAME * 2) : NULL;
    Word16 *saved_exc = MUTATING ? snapshot(exc_fx - EXC_HIST, (EXC_HIST + L_FRAME + 1) * 2) : NULL;
    Word16 *saved_exc2 = MUTATING ? snapshot(exc2_fx, L_FRAME * 2) : NULL;
    Word16 *saved_pitch = MUTATING ? snapshot(pitch_buf_fx, 4 * 2) : NULL;
    Word16 *saved_voice = MUTATING ? snapshot(voice_factors_fx, NB_SUBFR16k * 2) : NULL;
    Word16 *saved_bwe = MUTATING ? snapshot(bwe_exc_fx - BWE_HIST, (BWE_HIST + BWE_LEN) * 2) : NULL;
    Word16 saved_tmp_noise = *tmp_noise_fx, call_q_new = Q_new;
    if (MUTATING) {
        /* NB frames of a 16 kHz input are low-pass filtered (the conformance NB inputs are 8 kHz), the memories
         * of the first and later NELP frames, a partial copy of the channel-aware mode */
        if (st_fx->bwidth_fx == NB && mrand() % 2) st_fx->input_Fs_fx = 16000;
        if (mrand() % 3 == 0) st_fx->bwidth_fx = (Word16)(mrand() % 2 ? NB : WB);
        if (mrand() % 3 == 0) st_fx->last_nelp_mode_fx = (Word16)(mrand() & 1);
        if (mrand() % 4 == 0) st_fx->rf_mode = 1;
        if (mrand() % 3 == 0) st_fx->prev_Q_new = (Word16)(st_fx->prev_Q_new + mrange(-2, 2));
        if (mrand() % 4 == 0) st_fx->Local_VAD = (Word16)(mrand() & 1);
        if (mrand() % 3 == 0) { int shift_down = mrange(1, 4); for (int i = 0; i < L_FRAME; i++) res_fx[i] = (Word16)(res_fx[i] >> shift_down); }
        if (mrand() % 3 == 0) mutate_segment_levels(res_fx);
        for (int i = 0; i < NELP_LP_ORDER * 2 && mrand() % 2; i++) st_fx->nelp_lp_fit_mem[i] = (Word16)mrange(-3000, 3000);
    }
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put_frame_inputs(st_fx, mem, speech_fx, Aw_fx, Aq_fx, res_fx, exc_fx, bwe_exc_fx, shift, Q_new);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_encod_nelp_fx(st_fx, mem, speech_fx, Aw_fx, Aq_fx, res_fx, synth_fx, tmp_noise_fx, exc_fx, exc2_fx, pitch_buf_fx, voice_factors_fx, bwe_exc_fx, Q_new, shift);
    if (record) {
        arrow();
        put_frame_outputs(res_fx, synth_fx, exc_fx, exc2_fx, bwe_exc_fx, pitch_buf_fx, voice_factors_fx);
        put1("tmp_noise", *tmp_noise_fx);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        if (MUTATING) {
            restore(st_fx, saved_state, sizeof(Encoder_State_fx));
            restore(res_fx, saved_res, L_FRAME * 2); restore(synth_fx, saved_synth, L_FRAME * 2);
            restore(exc_fx - EXC_HIST, saved_exc, (EXC_HIST + L_FRAME + 1) * 2); restore(exc2_fx, saved_exc2, L_FRAME * 2);
            restore(pitch_buf_fx, saved_pitch, 4 * 2); restore(voice_factors_fx, saved_voice, NB_SUBFR16k * 2);
            restore(bwe_exc_fx - BWE_HIST, saved_bwe, (BWE_HIST + BWE_LEN) * 2);
            *tmp_noise_fx = saved_tmp_noise;
            __real_encod_nelp_fx(st_fx, mem, speech_fx, Aw_fx, Aq_fx, res_fx, synth_fx, tmp_noise_fx, exc_fx, exc2_fx, pitch_buf_fx, voice_factors_fx, bwe_exc_fx, call_q_new, shift);
        }
        finished();
        return;
    }
}

void __real_nelp_encoder_fx(Encoder_State_fx *st_fx, Word16 *in_fx, Word16 *exc_fx, Word16 *qIn1, Word16 reduce_gains);
void __wrap_nelp_encoder_fx(Encoder_State_fx *st_fx, Word16 *in_fx, Word16 *exc_fx, Word16 *qIn1, Word16 reduce_gains)
{
    int record = wanted("nelp");
    SAVE_STATE(st_fx);
    Word16 *saved_in = MUTATING ? snapshot(in_fx, L_FRAME * 2) : NULL;
    Word16 *saved_exc = MUTATING ? snapshot(exc_fx, L_FRAME * 2) : NULL;
    Word16 saved_q = *qIn1, saved_reduce = reduce_gains;
    if (MUTATING) {
        if (mrand() % 3 == 0) st_fx->bwidth_fx = (Word16)(mrand() % 3 == 0 ? NB : (mrand() & 1 ? WB : SWB));
        if (mrand() % 3 == 0) st_fx->last_nelp_mode_fx = (Word16)(mrand() & 1);
        if (mrand() % 3 == 0) st_fx->rf_mode = 1;
        if (mrand() % 3 == 0) reduce_gains = (Word16)(mrand() & 1);
        if (mrand() % 3 == 0) { int shift_down = mrange(1, 6); for (int i = 0; i < L_FRAME; i++) in_fx[i] = (Word16)(in_fx[i] >> shift_down); }
        if (mrand() % 5 == 0) for (int i = 0; i < L_FRAME; i++) in_fx[i] = 0;
        if (mrand() % 3 == 0) mutate_segment_levels(in_fx);
        if (mrand() % 3 == 0) *qIn1 = (Word16)(*qIn1 + mrange(-2, 3));
        if (mrand() % 4 == 0) st_fx->last_bwidth_fx = (Word16)mrange(NB, SWB);
    }
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put16("in", in_fx, L_FRAME);
        put1("q_in", *qIn1);
        put1("reduce_gains", reduce_gains);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_nelp_encoder_fx(st_fx, in_fx, exc_fx, qIn1, reduce_gains);
    if (record) {
        arrow();
        put16("exc", exc_fx, L_FRAME);
        put1("q_in", *qIn1);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        if (MUTATING) {
            restore(st_fx, saved_state, sizeof(Encoder_State_fx));
            restore(in_fx, saved_in, L_FRAME * 2); restore(exc_fx, saved_exc, L_FRAME * 2);
            *qIn1 = saved_q;
            __real_nelp_encoder_fx(st_fx, in_fx, exc_fx, qIn1, saved_reduce);
        }
        finished();
    }
}

void __real_encod_ppp_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 speech_fx[], const Word16 Aw_fx[], const Word16 Aq_fx[], Word16 *coder_type_fx, Word16 sharpFlag_fx, const Word16 T_op_fx[], const Word16 voicing_fx[], Word16 *res_fx, Word16 *synth_fx, Word16 *exc_fx, Word16 *exc2_fx, Word16 *pitch_buf_fx, Word16 *voice_factors, Word16 *bwe_exc, Word16 Q_new, Word16 shift);
void __wrap_encod_ppp_fx(Encoder_State_fx *st_fx, LPD_state *mem, const Word16 speech_fx[], const Word16 Aw_fx[], const Word16 Aq_fx[], Word16 *coder_type_fx, Word16 sharpFlag_fx, const Word16 T_op_fx[], const Word16 voicing_fx[], Word16 *res_fx, Word16 *synth_fx, Word16 *exc_fx, Word16 *exc2_fx, Word16 *pitch_buf_fx, Word16 *voice_factors, Word16 *bwe_exc, Word16 Q_new, Word16 shift)
{
    int record = wanted("encod_ppp");
    SAVE_STATE(st_fx);
    Word16 *saved_res = MUTATING ? snapshot(res_fx, L_FRAME * 2) : NULL;
    Word16 *saved_synth = MUTATING ? snapshot(synth_fx, L_FRAME * 2) : NULL;
    Word16 *saved_exc = MUTATING ? snapshot(exc_fx - EXC_HIST, (EXC_HIST + L_FRAME + 1) * 2) : NULL;
    Word16 *saved_exc2 = MUTATING ? snapshot(exc2_fx, L_FRAME * 2) : NULL;
    Word16 *saved_pitch = MUTATING ? snapshot(pitch_buf_fx, 4 * 2) : NULL;
    Word16 *saved_voice = MUTATING ? snapshot(voice_factors, NB_SUBFR16k * 2) : NULL;
    Word16 *saved_bwe = MUTATING ? snapshot(bwe_exc - BWE_HIST, (BWE_HIST + BWE_LEN) * 2) : NULL;
    Word16 saved_coder_type = *coder_type_fx;
    if (MUTATING) mutate_ppp_state(st_fx, T_op_fx[1], res_fx);
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put_frame_inputs(st_fx, mem, speech_fx, Aw_fx, Aq_fx, res_fx, exc_fx, bwe_exc, shift, Q_new);
        put1("coder_type", *coder_type_fx);
        put1("sharp", sharpFlag_fx);
        put16("t_op", T_op_fx, 3);
        put16("voicing", voicing_fx, 3);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_encod_ppp_fx(st_fx, mem, speech_fx, Aw_fx, Aq_fx, coder_type_fx, sharpFlag_fx, T_op_fx, voicing_fx, res_fx, synth_fx, exc_fx, exc2_fx, pitch_buf_fx, voice_factors, bwe_exc, Q_new, shift);
    if (record) {
        arrow();
        put1("bump_up", st_fx->bump_up_fx);
        put1("coder_type", *coder_type_fx);
        if (!st_fx->bump_up_fx) {
            /* a bumped-up frame writes none of the buffers (the synthesis only up to the bumped subframe) */
            put_frame_outputs(res_fx, synth_fx, exc_fx, exc2_fx, bwe_exc, pitch_buf_fx, voice_factors);
        }
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        if (MUTATING) {
            restore(st_fx, saved_state, sizeof(Encoder_State_fx));
            restore(res_fx, saved_res, L_FRAME * 2); restore(synth_fx, saved_synth, L_FRAME * 2);
            restore(exc_fx - EXC_HIST, saved_exc, (EXC_HIST + L_FRAME + 1) * 2); restore(exc2_fx, saved_exc2, L_FRAME * 2);
            restore(pitch_buf_fx, saved_pitch, 4 * 2); restore(voice_factors, saved_voice, NB_SUBFR16k * 2);
            restore(bwe_exc - BWE_HIST, saved_bwe, (BWE_HIST + BWE_LEN) * 2);
            *coder_type_fx = saved_coder_type;
            __real_encod_ppp_fx(st_fx, mem, speech_fx, Aw_fx, Aq_fx, coder_type_fx, sharpFlag_fx, T_op_fx, voicing_fx, res_fx, synth_fx, exc_fx, exc2_fx, pitch_buf_fx, voice_factors, bwe_exc, Q_new, shift);
        }
        finished();
    }
}

void __real_ppp_voiced_encoder_fx(Encoder_State_fx *st_fx, Word16 *in_fx, Word16 *out_fx, Word16 delay_fx, Word16 *lpc1_fx, Word16 *lpc2_fx, Word16 *exc_fx, Word16 *pitch_fx, Word16 vadsnr_fx, Word16 Qres);
void __wrap_ppp_voiced_encoder_fx(Encoder_State_fx *st_fx, Word16 *in_fx, Word16 *out_fx, Word16 delay_fx, Word16 *lpc1_fx, Word16 *lpc2_fx, Word16 *exc_fx, Word16 *pitch_fx, Word16 vadsnr_fx, Word16 Qres)
{
    int record = wanted("voiced");
    SAVE_STATE(st_fx);
    Word16 *saved_in = MUTATING ? snapshot(in_fx, L_FRAME * 2) : NULL;
    Word16 *saved_out = MUTATING ? snapshot(out_fx, L_FRAME * 2) : NULL;
    Word16 *saved_pitch = MUTATING ? snapshot(pitch_fx, NB_SUBFR * 2) : NULL;
    Word16 call_vadsnr = vadsnr_fx;
    if (MUTATING) {
        mutate_ppp_state(st_fx, delay_fx, in_fx);
        vadsnr_fx = st_fx->vadsnr_fx;
    }
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put16("in", in_fx, L_FRAME);
        put1("delay", delay_fx);
        put16("lpc1", lpc1_fx, M + 1);
        put16("lpc2", lpc2_fx, M + 1);
        put16("exc", exc_fx - EXC_HIST, EXC_HIST + L_FRAME);
        put1("vadsnr", vadsnr_fx);
        put1("qres", Qres);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_ppp_voiced_encoder_fx(st_fx, in_fx, out_fx, delay_fx, lpc1_fx, lpc2_fx, exc_fx, pitch_fx, vadsnr_fx, Qres);
    if (record) {
        arrow();
        put1("bump_up", st_fx->bump_up_fx);
        if (!st_fx->bump_up_fx) {
            /* a bumped-up frame leaves the output buffers as the caller had them (uninitialised) */
            put16("out", out_fx, L_FRAME);
            put16("pitch", pitch_fx, NB_SUBFR);
        }
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        if (MUTATING) {
            restore(st_fx, saved_state, sizeof(Encoder_State_fx));
            restore(in_fx, saved_in, L_FRAME * 2); restore(out_fx, saved_out, L_FRAME * 2);
            restore(pitch_fx, saved_pitch, NB_SUBFR * 2);
            __real_ppp_voiced_encoder_fx(st_fx, in_fx, out_fx, delay_fx, lpc1_fx, lpc2_fx, exc_fx, pitch_fx, call_vadsnr, Qres);
        }
        finished();
    }
}

Word16 __real_ppp_quarter_encoder_fx(DTFS_STRUCTURE_FX *CURRCW_Q_FX, DTFS_STRUCTURE_FX *TARGETCW_FX, Word16 prevCW_lag, DTFS_STRUCTURE_FX vCURRCW_NQ_FX, const Word16 *curr_lpc_fx, Word16 *lastLgainE_fx, Word16 *lastHgainE_fx, Word16 *lasterbE_fx, DTFS_STRUCTURE_FX PREV_CW_E_FX, Word16 *S_fx, Word16 *C_fx, Encoder_State_fx *st_fx);
Word16 __wrap_ppp_quarter_encoder_fx(DTFS_STRUCTURE_FX *CURRCW_Q_FX, DTFS_STRUCTURE_FX *TARGETCW_FX, Word16 prevCW_lag, DTFS_STRUCTURE_FX vCURRCW_NQ_FX, const Word16 *curr_lpc_fx, Word16 *lastLgainE_fx, Word16 *lastHgainE_fx, Word16 *lasterbE_fx, DTFS_STRUCTURE_FX PREV_CW_E_FX, Word16 *S_fx, Word16 *C_fx, Encoder_State_fx *st_fx)
{
    int record = wanted("quarter");
    Word16 flag;
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put_dtfs("curr_q", CURRCW_Q_FX);
        put_dtfs("target", TARGETCW_FX);
        put1("prev_lag", prevCW_lag);
        put_dtfs("curr_nq", &vCURRCW_NQ_FX);
        put16("lpc", curr_lpc_fx, M + 1);
        put_dtfs("prev_cw", &PREV_CW_E_FX);
        put1("is_state_gains", lastLgainE_fx == &st_fx->lastLgainE_fx && lastHgainE_fx == &st_fx->lastHgainE_fx && lasterbE_fx == st_fx->lasterbE_fx);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    flag = __real_ppp_quarter_encoder_fx(CURRCW_Q_FX, TARGETCW_FX, prevCW_lag, vCURRCW_NQ_FX, curr_lpc_fx, lastLgainE_fx, lastHgainE_fx, lasterbE_fx, PREV_CW_E_FX, S_fx, C_fx, st_fx);
    if (record) {
        arrow();
        put1("flag", flag);
        put_dtfs("curr_q", CURRCW_Q_FX);
        put_dtfs("target", TARGETCW_FX);
        put16("s", S_fx, 4 * CURRCW_Q_FX->lag_fx);
        put16("c", C_fx, 4 * CURRCW_Q_FX->lag_fx);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
    return flag;
}

void __real_set_ppp_mode_fx(Encoder_State_fx *st_fx, Word16 *coder_type, const Word16 noisy_speech_HO, const Word16 clean_speech_HO, const Word16 NB_speech_HO, const Word16 localVAD, const Word16 localVAD_he, Word16 *vad_flag, Word16 T_op_fx[], Word16 sp_aud_decision1);
void __wrap_set_ppp_mode_fx(Encoder_State_fx *st_fx, Word16 *coder_type, const Word16 noisy_speech_HO, const Word16 clean_speech_HO, const Word16 NB_speech_HO, const Word16 localVAD, const Word16 localVAD_he, Word16 *vad_flag, Word16 T_op_fx[], Word16 sp_aud_decision1)
{
    int record = wanted("ppp_mode");
    SAVE_STATE(st_fx);
    Word16 saved_coder_type = *coder_type, saved_vad_flag = *vad_flag, saved_t_op[3] = {T_op_fx[0], T_op_fx[1], T_op_fx[2]};
    Word16 noisy = noisy_speech_HO, clean = clean_speech_HO, nb = NB_speech_HO, vad = localVAD, vad_he = localVAD_he, sp_aud = sp_aud_decision1;
    if (MUTATING) {
        /* every flag the decision reads, over its whole range */
        static const Word16 types[] = {INACTIVE, UNVOICED, VOICED, GENERIC, TRANSITION, AUDIO};
        static const Word16 bands[] = {NB, WB, SWB};
        st_fx->ini_frame_fx = (Word16)(mrand() % 4 == 0 ? mrange(0, 6) : mrange(6, 400));
        st_fx->last_nelp_mode_fx = (Word16)(mrand() & 1);
        st_fx->pppcountE_fx = (Word16)mrange(0, 3);
        st_fx->last_coder_type_fx = types[mrand() % 6];
        st_fx->last_last_ppp_mode_fx = (Word16)(mrand() & 1);
        st_fx->rate_control_fx = (Word16)(mrand() & 1);
        st_fx->mode_QQF_fx = (Word16)(mrand() & 1);
        st_fx->ppp_mode_fx = (Word16)(mrand() & 1);
        st_fx->last_ppp_mode_fx = (Word16)(mrand() & 1);
        st_fx->set_ppp_generic_fx = (Word16)(mrand() & 1);
        if (mrand() % 6 == 0) st_fx->last_core_fx = HQ_CORE;
        st_fx->bwidth_fx = bands[mrand() % 3];
        st_fx->last_Opt_SC_VBR_fx = (Word16)(mrand() % 4 != 0);
        st_fx->old_pitch_buf_fx[2 * NB_SUBFR - 1] = (Word16)(mrand() % 4 == 0 ? mrange(PPP_LAG_THRLD_Q6 - 200, PPP_LAG_THRLD_Q6 + 200) : mrange(0, 200 * 64));
        *coder_type = types[mrand() % 6];
        *vad_flag = (Word16)(mrand() & 1);
        noisy = (Word16)(mrand() & 1); clean = (Word16)(mrand() & 1); nb = (Word16)(mrand() & 1);
        vad = (Word16)(mrand() & 1); vad_he = (Word16)(mrand() & 1); sp_aud = (Word16)(mrand() & 1);
        T_op_fx[1] = (Word16)(mrand() % 4 == 0 ? mrange(PPP_LAG_THRLD - 3, PPP_LAG_THRLD + 3) : mrange(19, 200));
    }
    if (record) {
        BEFORE_START
        rd_record_cldfb(st_fx);
        put1("coder_type", *coder_type);
        put1("noisy_ho", noisy);
        put1("clean_ho", clean);
        put1("nb_ho", nb);
        put1("local_vad", vad);
        put1("local_vad_he", vad_he);
        put1("vad_flag", *vad_flag);
        put16("t_op", T_op_fx, 3);
        put1("sp_aud_decision1", sp_aud);
        rd_dump_EncoderState(" in.", st_fx);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_set_ppp_mode_fx(st_fx, coder_type, noisy, clean, nb, vad, vad_he, vad_flag, T_op_fx, sp_aud);
    if (record) {
        arrow();
        put1("coder_type", *coder_type);
        put1("vad_flag", *vad_flag);
        rd_record_cldfb(st_fx);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        if (MUTATING) {
            restore(st_fx, saved_state, sizeof(Encoder_State_fx));
            *coder_type = saved_coder_type; *vad_flag = saved_vad_flag;
            T_op_fx[0] = saved_t_op[0]; T_op_fx[1] = saved_t_op[1]; T_op_fx[2] = saved_t_op[2];
            __real_set_ppp_mode_fx(st_fx, coder_type, noisy_speech_HO, clean_speech_HO, NB_speech_HO, localVAD, localVAD_he, vad_flag, T_op_fx, sp_aud_decision1);
        }
        finished();
    }
}

int main(int argc, char **argv)
{
    if (argc < 9 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run FUNCTION[_mut] STRIDE MAX_RECORDS EVS_cod-arguments\n");
        return 2;
    }
    static char function[32];
    snprintf(function, sizeof function, "%s", argv[2]);
    size_t length = strlen(function);
    if (length > 4 && !strcmp(function + length - 4, "_mut")) {
        function[length - 4] = 0;
        capture_mutate = 1;
    }
    capture_function = function;
    capture_stride = atol(argv[3]);
    capture_max = atol(argv[4]);
    if (capture_stride < 1) capture_stride = 1;
    argv[4] = argv[0];
    fflush(stdout);
    capture_stdout = dup(1);
    capture_null = open("/dev/null", O_WRONLY);
    dup2(capture_null, 1);
    reference_encoder_main(argc - 4, argv + 4);
    return 0;
}
