/* build-flags: -Wl,--wrap=hf_cod_fx -Wl,--wrap=dtx_fx -Wl,--wrap=CNG_enc_fx -Wl,--wrap=CNG_reset_enc_fx -Wl,--wrap=isf_enc_amr_wb_fx -Wl,--wrap=lsf_enc_fx */
/* Captures the calls of the high-band coder, DTX and CNG functions of a real encoder run
 * (lib_enc/encoder.c, compiled in unchanged as `reference_encoder_main`), so the Rust port is proven
 * on the inputs and states the encoder actually produces.
 *
 *   fn_enc_hfdtx_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is one of hf_cod, dtx, cng_enc, cng_reset. Every STRIDE-th call is recorded (every SID
 * frame of cng_enc as well), up to MAX_RECORDS records, one line each, `inputs -> outputs` in the
 * format of harness.h; whole encoder states are printed as ` in.` / ` st.` (and, for cng_enc, the
 * state right after the LSF quantiser it called as ` q.`) in the format of enc_state_dump.h. The
 * encoder's own console output is discarded. */
#include <math.h>
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static const char *capture_function;
static long capture_stride = 1, capture_max = 0, capture_calls = 0, capture_records = 0;
static int capture_stdout = -1, capture_null = -1;
static int in_cng_enc = 0, cng_quantiser_called = 0;
static long capture_inactive_calls = 0;

static void out_begin(void) { fflush(stdout); dup2(capture_stdout, 1); }
static void out_end(void) { fflush(stdout); dup2(capture_null, 1); }

static int wanted(int force)
{
    int record = capture_calls % capture_stride == 0 || force;
    capture_calls++;
    return record && capture_records < capture_max;
}

static void finished(void)
{
    if (++capture_records >= capture_max) { fflush(stdout); exit(0); }
}

static void put_bytes_words(const char *name, const Word16 *x, int n) { put16(name, x, n); }

void __real_hf_cod_fx(const Word32 core_brate_fx, const Word16 *speech16k_fx, const Word16 Aq_fx[], const Word16 exc_fx[], Word16 synth_fx[], Word16 *seed2_enc_fx, Word16 *mem_hp400_enc_fx, Word16 *mem_syn_hf_enc_fx, Word16 *mem_hf1_enc_fx, Word16 *mem_hf2_enc_fx, const Word16 dtxHangoverCount_fx, Word16 *gain_alpha_fx, Word16 *hf_gain_fx, Word16 Q_exc, Word16 Q_syn);
void __wrap_hf_cod_fx(const Word32 core_brate_fx, const Word16 *speech16k_fx, const Word16 Aq_fx[], const Word16 exc_fx[], Word16 synth_fx[], Word16 *seed2_enc_fx, Word16 *mem_hp400_enc_fx, Word16 *mem_syn_hf_enc_fx, Word16 *mem_hf1_enc_fx, Word16 *mem_hf2_enc_fx, const Word16 dtxHangoverCount_fx, Word16 *gain_alpha_fx, Word16 *hf_gain_fx, Word16 Q_exc, Word16 Q_syn)
{
    int record = !strcmp(capture_function, "hf_cod") && wanted(0);
    if (record) {
        out_begin();
        put1("core_brate", core_brate_fx);
        put16("speech16k", speech16k_fx, L_SUBFR16k);
        put16("aq", Aq_fx, M + 1);
        put16("exc", exc_fx, L_SUBFR);
        put16("synth", synth_fx, L_SUBFR);
        put1("seed", *seed2_enc_fx);
        put16("mem_hp400", mem_hp400_enc_fx, 6);
        put16("mem_syn_hf", mem_syn_hf_enc_fx, M);
        put16("mem_hf1", mem_hf1_enc_fx, L_FIR - 1);
        put16("mem_hf2", mem_hf2_enc_fx, L_FIR - 1);
        put1("hangover", dtxHangoverCount_fx);
        put1("gain_alpha", *gain_alpha_fx);
        put1("q_exc", Q_exc);
        put1("q_syn", Q_syn);
        out_end();
    }
    __real_hf_cod_fx(core_brate_fx, speech16k_fx, Aq_fx, exc_fx, synth_fx, seed2_enc_fx, mem_hp400_enc_fx, mem_syn_hf_enc_fx, mem_hf1_enc_fx, mem_hf2_enc_fx, dtxHangoverCount_fx, gain_alpha_fx, hf_gain_fx, Q_exc, Q_syn);
    if (record) {
        out_begin();
        arrow();
        put16("synth", synth_fx, L_SUBFR);
        put1("seed", *seed2_enc_fx);
        put16("mem_hp400", mem_hp400_enc_fx, 6);
        put16("mem_syn_hf", mem_syn_hf_enc_fx, M);
        put16("mem_hf1", mem_hf1_enc_fx, L_FIR - 1);
        put16("mem_hf2", mem_hf2_enc_fx, L_FIR - 1);
        put1("gain_alpha", *gain_alpha_fx);
        put1("hf_gain", *hf_gain_fx);
        end_line();
        out_end();
        finished();
    }
}

/* The fields dtx_fx switches modes with. A call that changes any of them is a transition (active to
 * inactive, a rate or bandwidth switch, CNG type or SID interval change, ...) and is always recorded,
 * on top of the periodic samples: those are the branches a periodic sample rarely lands on. */
typedef struct {
    Word16 cng_type, codec_mode, bwidth, opt_sc_vbr, rf_mode, opt_rf_on, interval_sid, max_sid, cng_hist_size, lp_cng_mode2, last_bwidth_cng, last_codec_mode_cng;
    Word32 total_brate, last_total_brate_cng;
} dtx_control;

static dtx_control dtx_control_of(const Encoder_State_fx *st)
{
    dtx_control c = {st->cng_type_fx, st->codec_mode, st->bwidth_fx, st->Opt_SC_VBR_fx, st->rf_mode, st->Opt_RF_ON, st->interval_SID_fx, st->max_SID_fx, st->cng_hist_size_fx, st->lp_cng_mode2, st->last_bwidth_cng_fx, st->last_codec_mode_cng, st->total_brate_fx, st->last_total_brate_cng_fx};
    return c;
}

/* dtx_synth: dtx_fx on real encoder states whose control fields are drawn at random within their
 * ranges. The conformance inputs keep most of the SID-interval and mode-switch branches of dtx_fx
 * out of reach (the SNR never lands between the interval limits, no RF state moves into a DTX
 * pause at 13.2 kbit/s, ...), so those are proven here instead: the state, the arguments and the
 * result are recorded exactly like a real call. */
static const Word32 synth_rates[] = {5900, 7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000};

static Word16 synth_mode_of(Word32 rate)
{
    switch (rate) {
    case 9600: case 16400: case 24400: case 48000: case 96000: case 128000: return MODE2;
    default: return MODE1;
    }
}

static Word32 synth_rate(void) { return synth_rates[next_random() % (sizeof(synth_rates) / sizeof(synth_rates[0]))]; }

static void synth_perturb(Encoder_State_fx *st, Word16 *vad)
{
    *vad = (Word16)(next_random() % 5 == 0);
    st->core_brate_fx = next_random() & 1 ? st->total_brate_fx : (next_random() & 1 ? SID_2k40 : FRAME_NO_DATA);
    st->ini_frame_fx = (Word16)random_range(3, 30);
    st->Opt_DTX_ON_fx = 1;
    st->var_SID_rate_flag_fx = (Word16)(next_random() % 4 != 0);
    st->VarDTX_cnt_voiced_fx = (Word16)(next_random() % 5 ? 50 : random_range(0, 50));
    st->VarDTX_cnt_noise_fx = (Word16)(next_random() % 5 ? 50 : random_range(0, 50));
    {
        double voiced = (double)random_range(1 << 8, 1 << 28) * (double)random_range(1, 64);
        double snr_db = (double)random_range(250, 650) / 10.0;
        double noise = voiced * pow(10.0, -snr_db / 10.0);
        double last_sid = noise * pow(10.0, (double)random_range(-90, 40) / 10.0);
        st->lt_ener_voiced_fx = (Word32)(voiced > 2147483000.0 ? 2147483000.0 : voiced);
        st->lt_ener_noise_fx = (Word32)(noise < 1.0 ? 1.0 : noise);
        st->lt_ener_last_SID_fx = (Word32)(last_sid < 1.0 ? 1.0 : last_sid);
    }
    st->interval_SID_fx = (Word16)random_range(8, 50);
    st->max_SID_fx = (Word16)(next_random() % 4 == 0 ? 3 : random_range(3, 50));
    st->cnt_SID_fx = (Word16)(next_random() % 3 == 0 ? 0 : random_range(0, st->max_SID_fx));
    st->cng_hist_size_fx = (Word16)random_range(3, DTX_HIST_SIZE);
    st->cng_type_fx = (Word16)(next_random() & 1 ? FD_CNG : LP_CNG);
    st->active_fr_cnt_fx = (Word16)random_range(0, 60);
    if (next_random() & 1) {
        /* near the thresholds (2, 9, 10 and 45 in Q16) that switch between LP and FD CNG */
        static const int thresholds[] = {2, 9, 10, 45};
        double t = (double)thresholds[next_random() % 4] * 65536.0;
        st->bckr_tilt_lt = (Word32)(t * (1.0 + (double)random_range(-200, 200) / 1000.0));
    } else {
        st->bckr_tilt_lt = (Word32)random_range(0, 60 * 65536);
    }
    st->lp_noise_fx = (Word16)random_range(0, 2000);
    st->clas_fx = (Word16)(next_random() & 1 ? VOICED_CLAS : UNVOICED_CLAS);
    st->fd_cng_reset_flag = 0;
    st->input_bwidth_fx = (Word16)random_range(NB, FB);
    if (!st->Opt_AMR_WB_fx) {
        Word32 rate = synth_rate(), last_rate = synth_rate();
        st->total_brate_fx = rate;
        st->codec_mode = synth_mode_of(rate);
        st->last_total_brate_fx = last_rate;
        st->last_total_brate_cng_fx = next_random() % 3 == 0 ? -1 : synth_rate();
        st->last_codec_mode_cng = synth_mode_of(st->last_total_brate_cng_fx < 0 ? rate : st->last_total_brate_cng_fx);
        st->last_core_brate_fx = next_random() & 1 ? (next_random() & 1 ? SID_2k40 : FRAME_NO_DATA) : last_rate;
        st->last_core_fx = (Word16)(next_random() % 4 ? ACELP_CORE : HQ_CORE);
        st->bwidth_fx = (Word16)random_range(NB, FB);
        st->last_bwidth_fx = (Word16)random_range(NB, FB);
        st->last_bwidth_cng_fx = (Word16)random_range(NB, FB);
        st->Opt_SC_VBR_fx = (Word16)(next_random() & 1);
        st->Opt_RF_ON = (Word16)(rate == 13200 && (next_random() & 1));
        st->rf_mode = (Word16)(next_random() % 3 == 0 ? st->Opt_RF_ON : (next_random() & 1));
        st->rf_fec_offset = (Word16)(next_random() & 1 ? 3 : 0);
        st->last_rf_mode_cng = (Word16)(next_random() & 1);
        st->lp_cng_mode2 = 0;
        if (next_random() % 4 == 0) {
            /* an active frame well after a pause: the counters reset and the CNG type may switch */
            *vad = 1;
            st->core_brate_fx = st->total_brate_fx;
            st->active_fr_cnt_fx = (Word16)random_range(20, 60);
        }
        if (next_random() % 3 == 0) {
            /* channel-aware (RF) encoding at 13.2 kbit/s moving into a pause */
            int scenario = (int)(next_random() % 3);
            st->rf_fec_offset = 3;
            st->rf_mode = 1;
            st->bwidth_fx = (Word16)random_range(NB, WB);
            st->last_bwidth_fx = (Word16)random_range(NB, WB);
            st->input_bwidth_fx = WB;
            st->lp_noise_fx = (Word16)random_range(0, 1200);
            *vad = 0;
            if (scenario == 0) {
                /* the rate of the last active frame is restored */
                st->last_total_brate_fx = 13200;
                do st->total_brate_fx = synth_rate(); while (st->total_brate_fx == 13200);
                st->codec_mode = synth_mode_of(st->total_brate_fx);
                st->last_core_brate_fx = next_random() & 1 ? SID_2k40 : FRAME_NO_DATA;
                st->Opt_RF_ON = (Word16)(next_random() & 1);
            } else {
                /* the pause is coded while RF is on: at 13.2 kbit/s in NB it falls back to MODE1 */
                st->total_brate_fx = scenario == 1 ? 13200 : synth_rate();
                st->codec_mode = synth_mode_of(st->total_brate_fx);
                st->last_total_brate_fx = st->total_brate_fx;
                st->last_total_brate_cng_fx = next_random() & 1 ? -1 : st->total_brate_fx;
                st->last_core_brate_fx = next_random() & 1 ? st->total_brate_fx : SID_2k40;
                st->Opt_RF_ON = 1;
            }
        }
    } else {
        st->last_core_brate_fx = next_random() & 1 ? (next_random() & 1 ? SID_1k75 : FRAME_NO_DATA) : st->total_brate_fx;
    }
}

static Encoder_State_fx *dtx_before, *dtx_after;
static long capture_transitions = 0;

void __real_dtx_fx(Encoder_State_fx *st_fx, const Word16 vad, const Word16 speech[], Word16 Q_speech);
void __wrap_dtx_fx(Encoder_State_fx *st_fx, const Word16 vad, const Word16 speech[], Word16 Q_speech)
{
    if (!strcmp(capture_function, "dtx_synth")) {
        if (!dtx_before) { dtx_before = malloc(sizeof(Encoder_State_fx)); dtx_after = malloc(sizeof(Encoder_State_fx)); }
        if (capture_calls++ % capture_stride == 0 && capture_records < capture_max && st_fx->ini_frame_fx > 2) {
            Word16 synth_vad;
            Encoder_State_fx *backup = malloc(sizeof(Encoder_State_fx));
            memcpy(backup, st_fx, sizeof(Encoder_State_fx));
            synth_perturb(st_fx, &synth_vad);
            memcpy(dtx_before, st_fx, sizeof(Encoder_State_fx));
            __real_dtx_fx(st_fx, synth_vad, speech, Q_speech);
            memcpy(dtx_after, st_fx, sizeof(Encoder_State_fx));
            memcpy(st_fx, dtx_before, sizeof(Encoder_State_fx));
            out_begin();
            rd_record_cldfb(st_fx);
            put1("vad", synth_vad);
            put1("q_speech", Q_speech);
            put16("speech", speech, L_FRAME);
            rd_dump_EncoderState(" in.", st_fx);
            memcpy(st_fx, dtx_after, sizeof(Encoder_State_fx));
            arrow();
            rd_record_cldfb(st_fx);
            rd_dump_EncoderState(" st.", st_fx);
            end_line();
            out_end();
            memcpy(st_fx, backup, sizeof(Encoder_State_fx));
            free(backup);
            finished();
        }
        __real_dtx_fx(st_fx, vad, speech, Q_speech);
        return;
    }
    if (strcmp(capture_function, "dtx")) { __real_dtx_fx(st_fx, vad, speech, Q_speech); return; }
    if (!dtx_before) { dtx_before = malloc(sizeof(Encoder_State_fx)); dtx_after = malloc(sizeof(Encoder_State_fx)); }
    /* every call is a candidate at STRIDE; an inactive frame past the start (the ones DTX acts on)
     * is also taken at every third such call */
    int inactive = vad == 0 && st_fx->ini_frame_fx > 2;
    int periodic = capture_calls++ % capture_stride == 0 || (inactive && capture_inactive_calls++ % 3 == 0);
    dtx_control before = dtx_control_of(st_fx);
    memcpy(dtx_before, st_fx, sizeof(Encoder_State_fx));
    __real_dtx_fx(st_fx, vad, speech, Q_speech);
    dtx_control after = dtx_control_of(st_fx);
    int transition = memcmp(&before, &after, sizeof(before)) != 0 && capture_transitions < 60;
    if (!((periodic && capture_records < capture_max) || transition)) return;
    capture_transitions += transition;
    memcpy(dtx_after, st_fx, sizeof(Encoder_State_fx));
    memcpy(st_fx, dtx_before, sizeof(Encoder_State_fx));
    out_begin();
    rd_record_cldfb(st_fx);
    put1("vad", vad);
    put1("q_speech", Q_speech);
    put16("speech", speech, L_FRAME);
    rd_dump_EncoderState(" in.", st_fx);
    memcpy(st_fx, dtx_after, sizeof(Encoder_State_fx));
    arrow();
    rd_record_cldfb(st_fx);
    rd_dump_EncoderState(" st.", st_fx);
    end_line();
    out_end();
    /* the run goes on to the end of the input for the transitions; the periodic samples have a cap */
    if (periodic && capture_records < capture_max) capture_records++;
}

void __real_CNG_reset_enc_fx(Encoder_State_fx *st_fx, LPD_state *mem, Word16 *pitch_buf, Word16 *voice_factors, Word16 VBR_cng_reset_flag);
void __wrap_CNG_reset_enc_fx(Encoder_State_fx *st_fx, LPD_state *mem, Word16 *pitch_buf, Word16 *voice_factors, Word16 VBR_cng_reset_flag)
{
    int record = !strcmp(capture_function, "cng_reset") && wanted(0);
    Encoder_State_fx *backup = NULL;
    Word16 vbr_pitch_buf[NB_SUBFR16k], vbr_voice_factors[NB_SUBFR16k];
    Word16 saved_pitch_buf[NB_SUBFR16k], saved_voice_factors[NB_SUBFR16k];
    if (record) {
        /* the same call with the other flag, on the state as it was (restored afterwards): the
         * reference only passes 1 from the SC-VBR unvoiced coder, which these runs do not use */
        backup = malloc(sizeof(Encoder_State_fx));
        memcpy(backup, st_fx, sizeof(Encoder_State_fx));
        memcpy(saved_pitch_buf, pitch_buf, sizeof(saved_pitch_buf));
        memcpy(saved_voice_factors, voice_factors, sizeof(saved_voice_factors));
        __real_CNG_reset_enc_fx(st_fx, mem, pitch_buf, voice_factors, 1);
        memcpy(vbr_pitch_buf, pitch_buf, sizeof(vbr_pitch_buf));
        memcpy(vbr_voice_factors, voice_factors, sizeof(vbr_voice_factors));
        out_begin();
        rd_record_cldfb(st_fx);
        put16("vbr_pitch_buf", vbr_pitch_buf, NB_SUBFR16k);
        put16("vbr_voice_factors", vbr_voice_factors, NB_SUBFR16k);
        rd_dump_EncoderState(" v.", st_fx);
        out_end();
        memcpy(st_fx, backup, sizeof(Encoder_State_fx));
        free(backup);
        memcpy(pitch_buf, saved_pitch_buf, sizeof(saved_pitch_buf));
        memcpy(voice_factors, saved_voice_factors, sizeof(saved_voice_factors));
        out_begin();
        rd_record_cldfb(st_fx);
        put1("vbr_flag", VBR_cng_reset_flag);
        put1("mem_is_lpdmem", mem == &st_fx->LPDmem);
        put16("pitch_buf", pitch_buf, NB_SUBFR16k);
        put16("voice_factors", voice_factors, NB_SUBFR16k);
        rd_dump_EncoderState(" in.", st_fx);
        out_end();
    }
    __real_CNG_reset_enc_fx(st_fx, mem, pitch_buf, voice_factors, VBR_cng_reset_flag);
    if (record) {
        out_begin();
        arrow();
        put16("pitch_buf", pitch_buf, NB_SUBFR16k);
        put16("voice_factors", voice_factors, NB_SUBFR16k);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

/* The LSF quantisers CNG_enc_fx calls are recorded as the state right after them. */
void __real_isf_enc_amr_wb_fx(Encoder_State_fx *st, Word16 *isf_new, Word16 *isp_new, Word16 *Aq, Word16 *stab_fac);
void __wrap_isf_enc_amr_wb_fx(Encoder_State_fx *st, Word16 *isf_new, Word16 *isp_new, Word16 *Aq, Word16 *stab_fac)
{
    int record = in_cng_enc == 2;
    if (record) {
        out_begin();
        put1("quantiser", 1);
        put16("qin_lsf", isf_new, M);
        put16("qin_lsp", isp_new, M);
        out_end();
    }
    __real_isf_enc_amr_wb_fx(st, isf_new, isp_new, Aq, stab_fac);
    if (record) {
        cng_quantiser_called = 1;
        out_begin();
        rd_record_cldfb(st);
        put16("q_lsf", isf_new, M);
        put16("q_lsp", isp_new, M);
        rd_dump_EncoderState(" q.", st);
        out_end();
    }
}

void __real_lsf_enc_fx(Encoder_State_fx *st_fx, const Word16 L_frame, const Word16 coder_type, Word16 *lsf_new, Word16 *lsp_new, Word16 *lsp_mid, Word16 *Aq, Word16 *stab_fac, const Word16 Nb_ACELP_frames, const Word16 Q_new);
void __wrap_lsf_enc_fx(Encoder_State_fx *st_fx, const Word16 L_frame, const Word16 coder_type, Word16 *lsf_new, Word16 *lsp_new, Word16 *lsp_mid, Word16 *Aq, Word16 *stab_fac, const Word16 Nb_ACELP_frames, const Word16 Q_new)
{
    int record = in_cng_enc == 2;
    if (record) {
        out_begin();
        put1("quantiser", 2);
        put16("qin_lsf", lsf_new, M);
        put16("qin_lsp", lsp_new, M);
        put1("q_coder_type", coder_type);
        put1("q_frames", Nb_ACELP_frames);
        put1("q_q_new", Q_new);
        put1("q_l_frame", L_frame);
        put1("q_null_mid_aq_stab", lsp_mid == NULL && Aq == NULL && stab_fac == NULL);
        out_end();
    }
    __real_lsf_enc_fx(st_fx, L_frame, coder_type, lsf_new, lsp_new, lsp_mid, Aq, stab_fac, Nb_ACELP_frames, Q_new);
    if (record) {
        cng_quantiser_called = 1;
        out_begin();
        rd_record_cldfb(st_fx);
        put16("q_lsf", lsf_new, M);
        put16("q_lsp", lsp_new, M);
        rd_dump_EncoderState(" q.", st_fx);
        out_end();
    }
}

void __real_CNG_enc_fx(Encoder_State_fx *st_fx, const Word16 L_frame, Word16 Aq[], const Word16 *speech, Word32 L_enr, Word16 *lsp_new, Word16 *lsf_new, Word16 *allow_cn_step, Word16 burst_ho_cnt, Word16 Q_new, Word32 *q_env, Word16 *sid_bw, Word16 *exc_mem2);
void __wrap_CNG_enc_fx(Encoder_State_fx *st_fx, const Word16 L_frame, Word16 Aq[], const Word16 *speech, Word32 L_enr, Word16 *lsp_new, Word16 *lsf_new, Word16 *allow_cn_step, Word16 burst_ho_cnt, Word16 Q_new, Word32 *q_env, Word16 *sid_bw, Word16 *exc_mem2)
{
    /* every SID frame after a burst of speech (the hangover history is rebuilt there), every third
     * other SID frame and, at STRIDE, the no-data frames */
    int sid = st_fx->core_brate_fx == SID_2k40 || st_fx->core_brate_fx == SID_1k75;
    static long sid_calls = 0;
    int record = !strcmp(capture_function, "cng_enc") && wanted((sid && burst_ho_cnt > 0) || (sid && st_fx->Opt_AMR_WB_fx) || (sid && sid_calls++ % 3 == 0));
    Word16 sid_bw_before = *sid_bw;
    if (record) {
        out_begin();
        rd_record_cldfb(st_fx);
        put1("l_frame", L_frame);
        put16("speech", speech - M, M + L_frame);
        put1("l_enr", L_enr);
        put16("lsp_new", lsp_new, M);
        put16("lsf_new", lsf_new, M);
        put1("burst_ho_cnt", burst_ho_cnt);
        put1("q_new", Q_new);
        put32("q_env", q_env, NUM_ENV_CNG);
        put1("sid_bw", sid_bw_before);
        put1("exc_mem2_is_state", exc_mem2 == st_fx->exc_mem2_fx);
        rd_dump_EncoderState(" in.", st_fx);
        out_end();
        in_cng_enc = 2;
        cng_quantiser_called = 0;
    }
    __real_CNG_enc_fx(st_fx, L_frame, Aq, speech, L_enr, lsp_new, lsf_new, allow_cn_step, burst_ho_cnt, Q_new, q_env, sid_bw, exc_mem2);
    if (record) {
        in_cng_enc = 0;
        out_begin();
        arrow();
        put1("quantiser_called", cng_quantiser_called);
        put16("aq", Aq, (L_frame >> 6) * (M + 1));
        put16("lsp_new", lsp_new, M);
        put16("lsf_new", lsf_new, M);
        put1("allow_cn_step", *allow_cn_step);
        put32("q_env", q_env, NUM_ENV_CNG);
        put1("sid_bw", *sid_bw);
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

int main(int argc, char **argv)
{
    if (argc < 9 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run FUNCTION STRIDE MAX_RECORDS EVS_cod-arguments\n");
        return 2;
    }
    capture_function = argv[2];
    seed_random("26442");
    capture_stride = atol(argv[3]);
    capture_max = atol(argv[4]);
    argv[4] = argv[0];
    fflush(stdout);
    capture_stdout = dup(1);
    capture_null = open("/dev/null", O_WRONLY);
    dup2(capture_null, 1);
    reference_encoder_main(argc - 4, argv + 4);
    return 0;
}
