/* build-flags: -Wl,--wrap=dtx_hangover_control_fx -Wl,--wrap=swb_CNG_enc_fx -Wl,--wrap=AdjustFirstSID -Wl,--wrap=FdCng_encodeSID -Wl,--wrap=generate_comfort_noise_enc -Wl,--wrap=core_encode_update_cng -Wl,--wrap=cng_params_postupd_fx */
/* Captures the calls of the DTX hangover control, the SHB comfort noise encoder and the FD-CNG
 * encoder functions of a real encoder run (lib_enc/encoder.c, compiled in unchanged as
 * `reference_encoder_main`), so the Rust port is proven on the inputs and states the encoder
 * actually produces.
 *
 *   fn_enc_dtxcng_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is one of hangover, swb_cng, adjust_first_sid, encode_sid, comfort_noise, update_cng,
 * postupd. Every STRIDE-th call is recorded, and the calls that matter (a SID frame, the first frame
 * of a CNG phase, the first CNG frame after an active one) as well, up to MAX_RECORDS records, one
 * line each, `inputs -> outputs` in the format of harness.h; the whole encoder state before (` in.`)
 * and after (` st.`) the call in the format of enc_state_dump.h. The decision to record is taken on
 * the state before the call, so the state is dumped live (the FD-CNG instance is a separate
 * allocation that a copy of the state would not carry). The encoder's own console output is
 * discarded. */
#include <math.h>
#include <stddef.h>
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static const char *capture_function;
static long capture_stride = 1, capture_max = 0, capture_calls = 0, capture_records = 0;
static int capture_stdout = -1, capture_null = -1;

static void out_begin(void) { fflush(stdout); dup2(capture_stdout, 1); }
static void out_end(void) { fflush(stdout); dup2(capture_null, 1); }

static int wanted(const char *function, int force)
{
    if (strcmp(capture_function, function)) return 0;
    int record = capture_calls % capture_stride == 0 || force;
    capture_calls++;
    return record && capture_records < capture_max;
}

static void finished(void)
{
    if (++capture_records >= capture_max) { fflush(stdout); exit(0); }
}

static int is_sid_or_no_data(const Encoder_State_fx *st)
{
    return st->core_brate_fx == SID_2k40 || st->core_brate_fx == FRAME_NO_DATA;
}

/* dtx_hangover_control_fx: every call is one of a burst's hangover frames; the hangover counter and
 * the history it averages decide the branches, so the records are spread over them by the counter. */
void __real_dtx_hangover_control_fx(Encoder_State_fx *st_fx, const Word16 lsp_new_fx[M]);

/* hangover_synth: dtx_hangover_control_fx on real encoder states with the hangover history and the
 * CNG state drawn around the current frame's: the conformance inputs end the hangover in a few
 * percent of the calls and rarely land near the thresholds, so the flag hardly depends on the
 * averaging constants there. The energies and LSPs of the history stay within a few tens of percent
 * and a fraction of the LSP range of the frame's own, the CNG state likewise, so that the decision
 * lands on both sides of every threshold. The state is perturbed for the calls and put back.
 *
 * The decision is one flag, so besides the drawn states the harness bisects, with the reference
 * itself, the CNG energy at which the flag flips (the two edges of the energy band that ends the
 * hangover) and records the two states either side of each edge: a change of one step of the
 * energy comparison moves an edge, which a drawn state would only notice by luck. */
static Word16 clamp16(int value);

/* One variable of the decision, moved from the drawn state: mode 0 the CNG energy, mode 1 every CNG
 * LSP by `value`, mode 2 only LSP `element`. */
static void hangover_apply(Encoder_State_fx *st_fx, const Encoder_State_fx *snapshot, int mode, int element, Word32 value)
{
    memcpy(st_fx, snapshot, sizeof(Encoder_State_fx));
    if (mode == 0) st_fx->lp_ener_fx = value;
    else if (mode == 1) for (int i = 0; i < M; i++) st_fx->lspCNG_fx[i] = clamp16(snapshot->lspCNG_fx[i] + (int)value);
    else st_fx->lspCNG_fx[element] = clamp16(snapshot->lspCNG_fx[element] + (int)value);
}

static Word16 hangover_flag_at(Encoder_State_fx *st_fx, const Encoder_State_fx *snapshot, const Word16 *lsp, int mode, int element, Word32 value)
{
    hangover_apply(st_fx, snapshot, mode, element, value);
    __real_dtx_hangover_control_fx(st_fx, lsp);
    return st_fx->hangover_terminate_flag_fx;
}

static void hangover_emit(Encoder_State_fx *st_fx, const Encoder_State_fx *snapshot, const Word16 *lsp, int mode, int element, Word32 value)
{
    hangover_apply(st_fx, snapshot, mode, element, value);
    out_begin();
    rd_record_cldfb(st_fx);
    put16("lsp_new", lsp, M);
    rd_dump_EncoderState(" in.", st_fx);
    out_end();
    __real_dtx_hangover_control_fx(st_fx, lsp);
    out_begin();
    arrow();
    rd_dump_EncoderState(" st.", st_fx);
    end_line();
    out_end();
    finished();
}

/* Scan the values `first`, `first + step`, ... (`factor` > 0: first * factor^n instead), bisect every
 * change of the flag down to adjacent values and record both sides. */
static void hangover_edges(Encoder_State_fx *st_fx, const Encoder_State_fx *snapshot, const Word16 *lsp, int mode, int element, double first, double step, int count)
{
    Word32 grid_previous = 0;
    Word16 flag_previous = 0;
    for (int n = 0; n < count; n++) {
        Word32 value = (Word32)(mode == 0 ? first * pow(step, n) : first + step * n);
        if (mode == 0 && value < 1) value = 1;
        Word16 flag = hangover_flag_at(st_fx, snapshot, lsp, mode, element, value);
        if (n > 0 && flag != flag_previous && value != grid_previous) {
            Word32 low = grid_previous, high = value;
            while (high - low > 1 || low - high > 1) {
                Word32 middle = low + (high - low) / 2;
                if (hangover_flag_at(st_fx, snapshot, lsp, mode, element, middle) == flag_previous) low = middle; else high = middle;
            }
            hangover_emit(st_fx, snapshot, lsp, mode, element, low);
            hangover_emit(st_fx, snapshot, lsp, mode, element, high);
        }
        flag_previous = flag;
        grid_previous = value;
    }
}

static Word16 clamp16(int value) { return (Word16)(value > 32767 ? 32767 : (value < -32768 ? -32768 : value)); }

static void hangover_synth(Encoder_State_fx *st_fx, const Word16 lsp_new_fx[M])
{
    static Encoder_State_fx *backup, *snapshot;
    Word16 lsp_frame[M];
    Word32 base = (Word32)random_range(64, 1 << 20) * (Word32)random_range(1, 64);
    /* mostly small spreads (the long hangovers only end when the history is tight), some wide */
    int spread = (int)(2400.0 * pow((double)next_random() / 2147483648.0, 3.0));
    int energy_spread = 50 + 100 * (int)(next_random() % 4);
    /* most states with a long hangover: that is where the history is averaged */
    int count = next_random() % 10 < 7 ? random_range(5, HO_HIST_SIZE) : random_range(2, 4);
    if (!backup) { backup = malloc(sizeof(Encoder_State_fx)); snapshot = malloc(sizeof(Encoder_State_fx)); }
    memcpy(backup, st_fx, sizeof(Encoder_State_fx));
    /* the averaging adds the history's LSPs with a saturating add: with the frame's own (Q15 cosines
     * up to 1) the sum of three or more overflows and the estimate is far from the CNG state, so half
     * of the long hangovers use LSPs scaled down to where the sum of eight fits */
    int lsp_shift = (count >= 3 && (next_random() & 1)) ? 3 : 0;
    for (int i = 0; i < M; i++) lsp_frame[i] = clamp16((lsp_new_fx[i] >> lsp_shift) + random_range(-spread, spread));
    st_fx->burst_ho_cnt_fx = (Word16)count;
    st_fx->ho_circ_size_fx = HO_HIST_SIZE;
    st_fx->ho_circ_ptr_fx = (Word16)random_range(0, HO_HIST_SIZE - 1);
    st_fx->L_frame_fx = (Word16)(next_random() & 1 ? L_FRAME : L_FRAME16k);
    st_fx->Opt_SC_VBR_fx = (Word16)(next_random() % 3 == 0);
    for (int k = 0; k < HO_HIST_SIZE; k++) {
        double factor = 1.0 + (double)random_range(-energy_spread, energy_spread) / 1000.0;
        st_fx->ho_ener_circ_fx[k] = (Word32)((double)base * factor);
        for (int i = 0; i < M; i++) st_fx->ho_lsp_circ_fx[k * M + i] = clamp16(lsp_frame[i] + random_range(-spread / 2, spread / 2));
    }
    {
        double factor = 1.0 + (double)random_range(-900, 900) / 1000.0 * ((next_random() & 1) ? 0.5 : 1.0);
        st_fx->lp_ener_fx = (Word32)((double)base * (factor < 0.05 ? 0.05 : factor));
    }
    for (int i = 0; i < M; i++) st_fx->lspCNG_fx[i] = clamp16(lsp_frame[i] + random_range(-spread / 2, spread / 2));
    st_fx->hangover_terminate_flag_fx = (Word16)(next_random() & 1);
    memcpy(snapshot, st_fx, sizeof(Encoder_State_fx));

    /* the drawn state itself */
    hangover_emit(st_fx, snapshot, lsp_frame, 0, 0, snapshot->lp_ener_fx);

    /* the edges: the CNG energy against the frame's (a grid of 5% steps from a fifth to five times
     * the current frame's), all CNG LSPs together, and one CNG LSP alone */
    {
        Word32 center = snapshot->ho_ener_circ_fx[snapshot->ho_circ_ptr_fx];
        hangover_edges(st_fx, snapshot, lsp_frame, 0, 0, (double)(center > 0 ? center : 1) * 0.2, 1.06, 56);
        hangover_edges(st_fx, snapshot, lsp_frame, 1, 0, -2000.0, 100.0, 41);
        hangover_edges(st_fx, snapshot, lsp_frame, 2, (int)(next_random() % M), 0.0, 100.0, 60);
    }
    memcpy(st_fx, backup, sizeof(Encoder_State_fx));
}

void __wrap_dtx_hangover_control_fx(Encoder_State_fx *st_fx, const Word16 lsp_new_fx[M])
{
    if (!strcmp(capture_function, "hangover_synth")) {
        if (capture_calls++ % capture_stride == 0 && capture_records < capture_max) hangover_synth(st_fx, lsp_new_fx);
        __real_dtx_hangover_control_fx(st_fx, lsp_new_fx);
        return;
    }
    static long per_counter[16];
    int counter = st_fx->burst_ho_cnt_fx & 15;
    int record = wanted("hangover", per_counter[counter]++ % 4 == 0);
    if (record) {
        out_begin();
        rd_record_cldfb(st_fx);
        put16("lsp_new", lsp_new_fx, M);
        rd_dump_EncoderState(" in.", st_fx);
        out_end();
    }
    __real_dtx_hangover_control_fx(st_fx, lsp_new_fx);
    if (record) {
        out_begin();
        arrow();
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

/* swb_CNG_enc_fx: every SID frame, every third no-data frame and, at STRIDE, the active frames. */
void __real_swb_CNG_enc_fx(Encoder_State_fx *st_fx, const Word16 *shb_speech_fx, const Word16 *syn_12k8_16k_fx);
void __wrap_swb_CNG_enc_fx(Encoder_State_fx *st_fx, const Word16 *shb_speech_fx, const Word16 *syn_12k8_16k_fx)
{
    static long no_data_calls = 0;
    int force = st_fx->core_brate_fx == SID_2k40 || (st_fx->core_brate_fx == FRAME_NO_DATA && no_data_calls++ % 3 == 0);
    int record = wanted("swb_cng", force);
    if (record) {
        out_begin();
        rd_record_cldfb(st_fx);
        put16("shb_speech", shb_speech_fx, L_FRAME16k);
        put16("syn_12k8_16k", syn_12k8_16k_fx, st_fx->L_frame_fx);
        rd_dump_EncoderState(" in.", st_fx);
        out_end();
    }
    __real_swb_CNG_enc_fx(st_fx, shb_speech_fx, syn_12k8_16k_fx);
    if (record) {
        out_begin();
        arrow();
        rd_dump_EncoderState(" st.", st_fx);
        end_line();
        out_end();
        finished();
    }
}

/* AdjustFirstSID: the first frame of a CNG phase (the branch that smooths the estimate), the frames
 * that store the noise estimate, and at STRIDE the active frames. */
Word16 __real_AdjustFirstSID(Word16 npart, Word32 *msPeriodog, Word16 msPeriodog_exp, Word32 *energy_ho, Word16 *energy_ho_exp, Word32 *msNoiseEst, Word16 *msNoiseEst_exp, Word32 *msNoiseEst_old, Word16 *msNoiseEst_old_exp, Word16 *active_frame_counter, Encoder_State_fx *stcod);
Word16 __wrap_AdjustFirstSID(Word16 npart, Word32 *msPeriodog, Word16 msPeriodog_exp, Word32 *energy_ho, Word16 *energy_ho_exp, Word32 *msNoiseEst, Word16 *msNoiseEst_exp, Word32 *msNoiseEst_old, Word16 *msNoiseEst_old_exp, Word16 *active_frame_counter, Encoder_State_fx *stcod)
{
    static long stored_calls = 0;
    int first = stcod->cnt_SID_fx == 1 && stcod->last_core_brate_fx > SID_2k40;
    int record = wanted("adjust_first_sid", first || (is_sid_or_no_data(stcod) && stored_calls++ % 5 == 0));
    if (record) {
        out_begin();
        rd_record_cldfb(stcod);
        put1("arguments_are_state", npart == stcod->hFdCngEnc_fx->hFdCngCom->npart && msPeriodog == stcod->hFdCngEnc_fx->msPeriodog && msNoiseEst == stcod->hFdCngEnc_fx->msNoiseEst && active_frame_counter == &stcod->hFdCngEnc_fx->hFdCngCom->active_frame_counter);
        put1("first_hangover_frame", first);
        rd_dump_EncoderState(" in.", stcod);
        out_end();
    }
    Word16 result = __real_AdjustFirstSID(npart, msPeriodog, msPeriodog_exp, energy_ho, energy_ho_exp, msNoiseEst, msNoiseEst_exp, msNoiseEst_old, msNoiseEst_old_exp, active_frame_counter, stcod);
    if (record) {
        out_begin();
        arrow();
        put1("result", result);
        rd_dump_EncoderState(" st.", stcod);
        end_line();
        out_end();
        finished();
    }
    return result;
}

/* FdCng_encodeSID: every SID frame at STRIDE. */
void __real_FdCng_encodeSID(HANDLE_FD_CNG_ENC stenc, Encoder_State_fx *corest, Word16 preemph_fac);
void __wrap_FdCng_encodeSID(HANDLE_FD_CNG_ENC stenc, Encoder_State_fx *corest, Word16 preemph_fac)
{
    int record = wanted("encode_sid", 0);
    if (record) {
        out_begin();
        rd_record_cldfb(corest);
        put1("stenc_is_state", stenc == corest->hFdCngEnc_fx);
        put1("preemph_fac", preemph_fac);
        rd_dump_EncoderState(" in.", corest);
        out_end();
    }
    __real_FdCng_encodeSID(stenc, corest, preemph_fac);
    if (record) {
        out_begin();
        arrow();
        rd_dump_EncoderState(" st.", corest);
        end_line();
        out_end();
        finished();
    }
}

/* generate_comfort_noise_enc: every CNG frame at STRIDE, and the first one after an active frame
 * (the buffer reset and the overlap-add with the last active frame). */
void __real_generate_comfort_noise_enc(Encoder_State_fx *stcod, Word16 Q_new, Word16 gen_exc);
void __wrap_generate_comfort_noise_enc(Encoder_State_fx *stcod, Word16 Q_new, Word16 gen_exc)
{
    int after_active = stcod->last_core_brate_fx > SID_2k40;
    /* comfort_noise_synth: the first comfort noise frame after an active TCX frame of MODE2 with
     * the window state of the last frame drawn from what a TCX frame can leave (the conformance
     * inputs leave the TCX overlap without the ALDO window out of reach), recorded like a real
     * call: the state is perturbed before it is dumped and the real function runs on it. */
    if (!strcmp(capture_function, "comfort_noise_synth")) {
        static const Word16 modes[] = {FULL_OVERLAP, MIN_OVERLAP, HALF_OVERLAP, ALDO_WINDOW};
        if (after_active && stcod->codec_mode == MODE2 && stcod->last_core_fx > ACELP_CORE) {
            stcod->tcx_cfg.last_aldo = (Word16)(next_random() & 1);
            stcod->tcx_cfg.tcx_last_overlap_mode = modes[next_random() % 4];
        } else {
            after_active = 0;
            __real_generate_comfort_noise_enc(stcod, Q_new, gen_exc);
            return;
        }
    }
    int record = (!strcmp(capture_function, "comfort_noise_synth") && capture_records < capture_max) || wanted("comfort_noise", after_active);
    if (record) {
        out_begin();
        rd_record_cldfb(stcod);
        put1("q_new", Q_new);
        put1("gen_exc", gen_exc);
        put1("after_active", after_active);
        rd_dump_EncoderState(" in.", stcod);
        out_end();
    }
    __real_generate_comfort_noise_enc(stcod, Q_new, gen_exc);
    if (record) {
        out_begin();
        arrow();
        rd_dump_EncoderState(" st.", stcod);
        end_line();
        out_end();
        finished();
    }
}

/* core_encode_update_cng: every CNG frame of the FD-CNG at STRIDE, SID frames (the energy index) and
 * the first frame after an active one. */
void __real_core_encode_update_cng(Encoder_State_fx *st, Word16 *timeDomainBuffer, Word16 *A, Word16 *Aw, Word16 Q_new, Word16 shift);
void __wrap_core_encode_update_cng(Encoder_State_fx *st, Word16 *timeDomainBuffer, Word16 *A, Word16 *Aw, Word16 Q_new, Word16 shift)
{
    static long sid_calls = 0;
    int force = st->last_core_brate_fx > SID_2k40 || (st->core_brate_fx == SID_2k40 && sid_calls++ % 2 == 0);
    int record = wanted("update_cng", force);
    if (record) {
        out_begin();
        rd_record_cldfb(st);
        put1("time_domain_is_state", timeDomainBuffer == st->hFdCngEnc_fx->hFdCngCom->timeDomainBuffer);
        put1("a_is_state", A == st->hFdCngEnc_fx->hFdCngCom->A_cng);
        put16("aw", Aw, (st->L_frame_fx >> 6) * (M + 1));
        put1("q_new", Q_new);
        put1("shift", shift);
        rd_dump_EncoderState(" in.", st);
        out_end();
    }
    __real_core_encode_update_cng(st, timeDomainBuffer, A, Aw, Q_new, shift);
    if (record) {
        out_begin();
        arrow();
        rd_dump_EncoderState(" st.", st);
        end_line();
        out_end();
        finished();
    }
}

/* cng_params_postupd_fx: every call that has postponed excitations to process, and at STRIDE the
 * others. Its arguments are fields of the state; the harness checks that they are. */
void __real_cng_params_postupd_fx(const Word16 ho_circ_ptr, Word16 *cng_buf_cnt, const Word16 *const cng_exc2_buf, const Word16 *const cng_Qexc_buf, const Word32 *const cng_brate_buf, Word32 ho_env_circ[]);
void __wrap_cng_params_postupd_fx(const Word16 ho_circ_ptr, Word16 *cng_buf_cnt, const Word16 *const cng_exc2_buf, const Word16 *const cng_Qexc_buf, const Word32 *const cng_brate_buf, Word32 ho_env_circ[])
{
    /* the state is the one whose field the counter pointer is: recover it from that address */
    Encoder_State_fx *st = (Encoder_State_fx *)((char *)cng_buf_cnt - offsetof(Encoder_State_fx, cng_buf_cnt));
    int record = wanted("postupd", *cng_buf_cnt > 1);
    if (record) {
        out_begin();
        rd_record_cldfb(st);
        put1("arguments_are_state", ho_circ_ptr == st->ho_circ_ptr_fx && cng_exc2_buf == st->cng_exc2_buf && cng_Qexc_buf == st->cng_Qexc_buf && cng_brate_buf == st->cng_brate_buf && ho_env_circ == st->ho_env_circ_fx);
        rd_dump_EncoderState(" in.", st);
        out_end();
    }
    __real_cng_params_postupd_fx(ho_circ_ptr, cng_buf_cnt, cng_exc2_buf, cng_Qexc_buf, cng_brate_buf, ho_env_circ);
    if (record) {
        out_begin();
        arrow();
        rd_dump_EncoderState(" st.", st);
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
