/* build-flags: -Wl,--wrap=coder_tcx -Wl,--wrap=coder_tcx_post -Wl,--wrap=ProcessIGF -Wl,--wrap=tcx_ltp_encode -Wl,--wrap=MDCT_selector -Wl,--wrap=GplcTcxEncSetup -Wl,--wrap=encoderSideLossSimulation -Wl,--wrap=encSideSpecPowDiffuseDetector -Wl,--wrap=updateSpecPowDiffuseIdx -Wl,--wrap=enc_prm_side_Info -Wl,--wrap=gPLC_encInfo */
/* Captures the calls the encoder makes to the TCX coder and its helpers (cod_tcx.c, tcx_ltp_enc.c,
 * mdct_selector.c, guided_plc_enc.c, plc_enc_ext.c), from a real run of the unchanged reference
 * encoder (lib_enc/encoder.c compiled in as `reference_encoder_main`), so the Rust ports are proven
 * on inputs and states the encoder actually produces.
 *
 *   fn_enc_tcx_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is one of coder_tcx, coder_tcx_rare, coder_tcx_post, tcx_ltp_encode, mdct_selector, gplc_setup, gplc_loss,
 * gplc_diffuse, gplc_idx, gplc_side, gplc_info, or `summary` (one short line per coder_tcx call).
 * Every STRIDE-th call is recorded up to MAX_RECORDS records, one line each, `inputs -> outputs` in
 * the format of harness.h: the whole encoder state before (` in.`) and after (` st.`) the call where the
 * function takes the state, every input and output buffer, and the hidden STL `Carry` / `Overflow`
 * flags. A coder_tcx record also holds what ProcessIGF (not ported with this bundle) did inside it:
 * the state, spectrum and power spectrum going into it (` igf_in.`) and coming out (` igf_out.`). */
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

static void put_flags(const char *pre)
{
    printf(" %scarry=%d %soverflow=%d", pre, (int)Carry, pre, (int)Overflow);
}

/* ---- ProcessIGF: what it did inside the coder_tcx being recorded ---- */
static int igf_active = 0;
static char *igf_text = NULL;
static size_t igf_length = 0;

void __real_ProcessIGF(IGF_ENC_INSTANCE_HANDLE const hInstance, Encoder_State_fx *st, Word32 pMDCTSpectrum[], Word16 *pMDCTSpectrum_e, Word32 pPowerSpectrum[], Word16 *pPowerSpectrum_e, Word16 isTCX20, Word16 isTNSActive, Word16 isTransition, Word16 frameno);
void __wrap_ProcessIGF(IGF_ENC_INSTANCE_HANDLE const hInstance, Encoder_State_fx *st, Word32 pMDCTSpectrum[], Word16 *pMDCTSpectrum_e, Word32 pPowerSpectrum[], Word16 *pPowerSpectrum_e, Word16 isTCX20, Word16 isTNSActive, Word16 isTransition, Word16 frameno)
{
    if (igf_active) {
        FILE *saved = stdout;
        FILE *memory = open_memstream(&igf_text, &igf_length);
        fflush(stdout);
        stdout = memory;
        rd_record_cldfb(st);
        put1("igf_calls", 1);
        put32("igf_spec_in", pMDCTSpectrum, N_MAX); put1("igf_spec_e_in", *pMDCTSpectrum_e);
        put32("igf_power_in", pPowerSpectrum, N_MAX); put1("igf_power_e_in", *pPowerSpectrum_e);
        put1("igf_tcx20", isTCX20); put1("igf_tns", isTNSActive); put1("igf_transition", isTransition); put1("igf_frameno", frameno);
        put_flags("igf_in_");
        rd_dump_EncoderState(" igf_in.", st);
        __real_ProcessIGF(hInstance, st, pMDCTSpectrum, pMDCTSpectrum_e, pPowerSpectrum, pPowerSpectrum_e, isTCX20, isTNSActive, isTransition, frameno);
        put32("igf_spec_out", pMDCTSpectrum, N_MAX); put1("igf_spec_e_out", *pMDCTSpectrum_e);
        put32("igf_power_out", pPowerSpectrum, N_MAX); put1("igf_power_e_out", *pPowerSpectrum_e);
        put_flags("igf_out_");
        rd_record_cldfb(st);
        rd_dump_EncoderState(" igf_out.", st);
        fflush(stdout);
        fclose(memory);
        stdout = saved;
        return;
    }
    __real_ProcessIGF(hInstance, st, pMDCTSpectrum, pMDCTSpectrum_e, pPowerSpectrum, pPowerSpectrum_e, isTCX20, isTNSActive, isTransition, frameno);
}

void __real_coder_tcx(Word16 n, TCX_config *tcx_cfg, Word16 A[], Word16 Aqind[], Word16 synth[], Word16 L_frame_glob, Word16 L_frameTCX_glob, Word16 L_spec, Word16 nb_bits, Word8 tcxonly, Word32 spectrum[], Word16 *spectrum_e, LPD_state *LPDmem, Word16 prm[], Encoder_State_fx *st, CONTEXT_HM_CONFIG *hm_cfg);
void __wrap_coder_tcx(Word16 n, TCX_config *tcx_cfg, Word16 A[], Word16 Aqind[], Word16 synth[], Word16 L_frame_glob, Word16 L_frameTCX_glob, Word16 L_spec, Word16 nb_bits, Word8 tcxonly, Word32 spectrum[], Word16 *spectrum_e, LPD_state *LPDmem, Word16 prm[], Encoder_State_fx *st, CONTEXT_HM_CONFIG *hm_cfg)
{
    /* coder_tcx_rare: only the frames that are not an ordinary TCX frame after a TCX frame (the transition
     * from ACELP, the short overlaps), which a stride would hardly ever hit */
    int rare = !(st->last_core_fx == TCX_20_CORE && tcx_cfg->tcx_last_overlap_mode == ALDO_WINDOW && tcx_cfg->tcx_curr_overlap_mode == ALDO_WINDOW);
    int record = 0;
    if (!strcmp(capture_function, "coder_tcx")) record = wanted("coder_tcx");
    else if (rare) record = wanted("coder_tcx_rare");
    if (!strcmp(capture_function, "summary")) {
        out_begin();
        printf("l_frame=%d l_frame_tcx=%d l_spec=%d nb_bits=%d tcxonly=%d igf=%d tns=%d ari=%d plc_wave=%d last_core=%d last_overlap=%d curr_overlap=%d brate=%d bwidth=%d hm=%d\n", (int)L_frame_glob, (int)L_frameTCX_glob, (int)L_spec, (int)nb_bits, (int)tcxonly, (int)st->igf, (int)tcx_cfg->fIsTNSAllowed, (int)st->tcx_lpc_shaped_ari, (int)st->enablePlcWaveadjust, (int)st->last_core_fx, (int)tcx_cfg->tcx_last_overlap_mode, (int)tcx_cfg->tcx_curr_overlap_mode, (int)st->total_brate_fx, (int)st->bwidth_fx, (int)tcx_cfg->ctx_hm);
        out_end();
    }
    if (record) {
        BEFORE_START
        if (tcx_cfg != &st->tcx_cfg || LPDmem != &st->LPDmem || synth != st->synth) { fprintf(stderr, "coder_tcx arguments are not the encoder's own\n"); exit(3); }
        rd_record_cldfb(st);
        put1("n", n); put16("a", A, M + 1); put16("aqind", Aqind, M + 1);
        put1("l_frame_glob", L_frame_glob); put1("l_frame_tcx_glob", L_frameTCX_glob); put1("l_spec", L_spec);
        put1("nb_bits", nb_bits); put1("tcxonly", tcxonly);
        put16("prm", prm, 2 * NPRM_DIV);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
        igf_active = 1;
        free(igf_text); igf_text = NULL; igf_length = 0;
    }
    /* the reference leaves the counts of an unconfigured model as stack garbage; nothing reads them until
     * ConfigureContextHm has set them, so a known start changes no behaviour */
    hm_cfg->numPeakIndices = 0; hm_cfg->numHoleIndices = 0;
    __real_coder_tcx(n, tcx_cfg, A, Aqind, synth, L_frame_glob, L_frameTCX_glob, L_spec, nb_bits, tcxonly, spectrum, spectrum_e, LPDmem, prm, st, hm_cfg);
    if (record) {
        int used = hm_cfg->numPeakIndices + hm_cfg->numHoleIndices + 1;
        igf_active = 0;
        arrow();
        if (igf_text != NULL) { fputs(igf_text, stdout); free(igf_text); igf_text = NULL; } else put1("igf_calls", 0);
        put1("spectrum_e", *spectrum_e); put32("spectrum", spectrum, N_MAX); put16("prm", prm, 2 * NPRM_DIV);
        put1("hm_peaks", hm_cfg->numPeakIndices); put1("hm_holes", hm_cfg->numHoleIndices);
        put16("hm_index", hm_cfg->indexBuffer, used);
        put_flags("");
        rd_record_cldfb(st);
        rd_dump_EncoderState(" st.", st);
        end_line();
        out_end();
        finished();
    }
}

void __real_coder_tcx_post(Encoder_State_fx *st, LPD_state *LPDmem, TCX_config *tcx_cfg, Word16 *synth, const Word16 *A, const Word16 *Ai, Word16 *wsig, Word16 Q_new, Word16 shift);
void __wrap_coder_tcx_post(Encoder_State_fx *st, LPD_state *LPDmem, TCX_config *tcx_cfg, Word16 *synth, const Word16 *A, const Word16 *Ai, Word16 *wsig, Word16 Q_new, Word16 shift)
{
    int record = wanted("coder_tcx_post");
    if (record) {
        BEFORE_START
        if (tcx_cfg != &st->tcx_cfg || LPDmem != &st->LPDmem || synth != st->synth || wsig != st->wspeech_enc) { fprintf(stderr, "coder_tcx_post arguments are not the encoder's own\n"); exit(3); }
        rd_record_cldfb(st);
        put16("a", A, M + 1); put16("ai", Ai, NB_SUBFR16k * (M + 1)); put1("q_new", Q_new); put1("shift", shift);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_coder_tcx_post(st, LPDmem, tcx_cfg, synth, A, Ai, wsig, Q_new, shift);
    if (record) {
        arrow(); put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st); end_line(); out_end(); finished();
    }
}

void __real_tcx_ltp_encode(Word8 tcxltp_on, Word8 tcxOnly, Word16 tcxMode, Word16 L_frame, Word16 L_subfr, Word16 *speech, Word16 *speech_ltp, Word16 *wsp, Word16 Top, Word16 *ltp_param, Word16 *ltp_bits, Word16 *pitch_int, Word16 *pitch_fr, Word16 *gain, Word16 *pitch_int_past, Word16 *pitch_fr_past, Word16 *gain_past, Word16 *norm_corr_past, Word16 last_core, Word16 pitmin, Word16 pitfr1, Word16 pitfr2, Word16 pitmax, Word16 pitres, struct TransientDetection const *pTransientDetection, Word8 SideInfoOnly, Word16 *A, Word16 lpcorder);
static Encoder_State_fx *ltp_state;
void __wrap_tcx_ltp_encode(Word8 tcxltp_on, Word8 tcxOnly, Word16 tcxMode, Word16 L_frame, Word16 L_subfr, Word16 *speech, Word16 *speech_ltp, Word16 *wsp, Word16 Top, Word16 *ltp_param, Word16 *ltp_bits, Word16 *pitch_int, Word16 *pitch_fr, Word16 *gain, Word16 *pitch_int_past, Word16 *pitch_fr_past, Word16 *gain_past, Word16 *norm_corr_past, Word16 last_core, Word16 pitmin, Word16 pitfr1, Word16 pitfr2, Word16 pitmax, Word16 pitres, struct TransientDetection const *pTransientDetection, Word8 SideInfoOnly, Word16 *A, Word16 lpcorder)
{
    int record = wanted("tcx_ltp_encode");
    /* the pointers are the state's own: ltp_param is &st->tcxltp_param, so the state starts there */
    Encoder_State_fx *st = (Encoder_State_fx *)((char *)ltp_param - offsetof(Encoder_State_fx, tcxltp_param));
    if (record) {
        BEFORE_START
        if (ltp_bits != &st->tcxltp_bits || pitch_int != &st->tcxltp_pitch_int || pitch_fr != &st->tcxltp_pitch_fr || gain != &st->tcxltp_gain ||
            pitch_int_past != &st->tcxltp_pitch_int_past || pitch_fr_past != &st->tcxltp_pitch_fr_past || gain_past != &st->tcxltp_gain_past ||
            norm_corr_past != &st->tcxltp_norm_corr_past || (const void *)pTransientDetection != (const void *)&st->transientDetection) {
            fprintf(stderr, "tcx_ltp_encode arguments are not the encoder's own\n"); exit(3);
        }
        rd_record_cldfb(st);
        put1("tcxltp_on", tcxltp_on); put1("tcx_only", tcxOnly); put1("tcx_mode", tcxMode); put1("l_frame", L_frame); put1("l_subfr", L_subfr);
        put1("speech_at", speech - st->buf_speech_enc); put1("speech_ltp_at", speech_ltp - st->buf_speech_ltp); put1("wsp_at", wsp - st->buf_wspeech_enc);
        put1("top", Top); put1("last_core", last_core); put1("pitmin", pitmin); put1("pitfr1", pitfr1); put1("pitfr2", pitfr2); put1("pitmax", pitmax); put1("pitres", pitres);
        put1("side_info_only", SideInfoOnly); put1("lpcorder", lpcorder); put1("has_a", A != NULL);
        if (A != NULL) put16("a", A, lpcorder + 1);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_tcx_ltp_encode(tcxltp_on, tcxOnly, tcxMode, L_frame, L_subfr, speech, speech_ltp, wsp, Top, ltp_param, ltp_bits, pitch_int, pitch_fr, gain, pitch_int_past, pitch_fr_past, gain_past, norm_corr_past, last_core, pitmin, pitfr1, pitfr2, pitmax, pitres, pTransientDetection, SideInfoOnly, A, lpcorder);
    if (record) {
        arrow(); put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st); end_line(); out_end(); finished();
    }
    (void)ltp_state;
}

void __real_MDCT_selector(Encoder_State_fx *st, Word16 sp_floor, Word16 Etot, Word16 cor_map_sum, const Word16 voicing[], const Word32 enerBuffer[], Word16 enerBuffer_exp, Word16 vadflag);
void __wrap_MDCT_selector(Encoder_State_fx *st, Word16 sp_floor, Word16 Etot, Word16 cor_map_sum, const Word16 voicing[], const Word32 enerBuffer[], Word16 enerBuffer_exp, Word16 vadflag)
{
    int record = wanted("mdct_selector");
    if (record) {
        BEFORE_START
        rd_record_cldfb(st);
        put1("sp_floor", sp_floor); put1("etot", Etot); put1("cor_map_sum", cor_map_sum); put16("voicing", voicing, 3);
        put32("ener_buffer", enerBuffer, CLDFB_NO_CHANNELS_MAX); put1("ener_buffer_exp", enerBuffer_exp); put1("vadflag", vadflag);
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_MDCT_selector(st, sp_floor, Etot, cor_map_sum, voicing, enerBuffer, enerBuffer_exp, vadflag);
    if (record) {
        arrow(); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st); end_line(); out_end(); finished();
    }
}

void __real_GplcTcxEncSetup(Encoder_State_fx *st, HANDLE_PLC_ENC_EVS hPlc_Ext, Word16 Q_new);
void __wrap_GplcTcxEncSetup(Encoder_State_fx *st, HANDLE_PLC_ENC_EVS hPlc_Ext, Word16 Q_new)
{
    int record = wanted("gplc_setup");
    if (record) {
        BEFORE_START
        if (hPlc_Ext != &st->plcExt) { fprintf(stderr, "GplcTcxEncSetup arguments are not the encoder's own\n"); exit(3); }
        rd_record_cldfb(st);
        put1("q_new", Q_new);
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_GplcTcxEncSetup(st, hPlc_Ext, Q_new);
    if (record) { arrow(); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st); end_line(); out_end(); finished(); }
}

void __real_encoderSideLossSimulation(Encoder_State_fx *st, HANDLE_PLC_ENC_EVS hPlc_Ext, Word16 *lsf_q, Word16 stab_fac, Word8 calcOnlyISF, const Word16 L_frame);
void __wrap_encoderSideLossSimulation(Encoder_State_fx *st, HANDLE_PLC_ENC_EVS hPlc_Ext, Word16 *lsf_q, Word16 stab_fac, Word8 calcOnlyISF, const Word16 L_frame)
{
    int record = wanted("gplc_loss");
    if (record) {
        BEFORE_START
        if (hPlc_Ext != &st->plcExt) { fprintf(stderr, "encoderSideLossSimulation arguments are not the encoder's own\n"); exit(3); }
        rd_record_cldfb(st);
        put16("lsf_q", lsf_q, M); put1("stab_fac", stab_fac); put1("calc_only_isf", calcOnlyISF); put1("l_frame", L_frame);
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_encoderSideLossSimulation(st, hPlc_Ext, lsf_q, stab_fac, calcOnlyISF, L_frame);
    if (record) { arrow(); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st); end_line(); out_end(); finished(); }
}

Word16 __real_encSideSpecPowDiffuseDetector(Word16 *lsf_ref, Word16 *lsf_con, Word32 sr_core, Word16 *prev_lsf4_mean, Word8 sw, Word16 coder_type);
Word16 __wrap_encSideSpecPowDiffuseDetector(Word16 *lsf_ref, Word16 *lsf_con, Word32 sr_core, Word16 *prev_lsf4_mean, Word8 sw, Word16 coder_type)
{
    int record = wanted("gplc_diffuse");
    Word16 result;
    if (record) {
        BEFORE_START
        put16("lsf_ref", lsf_ref, M); put16("lsf_con", lsf_con, M); put1("sr_core", sr_core); put1("prev", *prev_lsf4_mean); put1("sw", sw); put1("coder_type", coder_type);
        BEFORE_END
        EMIT_BEFORE
    }
    result = __real_encSideSpecPowDiffuseDetector(lsf_ref, lsf_con, sr_core, prev_lsf4_mean, sw, coder_type);
    if (record) { arrow(); put1("result", result); put1("prev", *prev_lsf4_mean); end_line(); out_end(); finished(); }
    return result;
}

void __real_updateSpecPowDiffuseIdx(Encoder_State_fx *st);
void __wrap_updateSpecPowDiffuseIdx(Encoder_State_fx *st)
{
    int record = wanted("gplc_idx");
    if (record) {
        BEFORE_START
        rd_record_cldfb(st);
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_updateSpecPowDiffuseIdx(st);
    if (record) { arrow(); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st); end_line(); out_end(); finished(); }
}

void __real_enc_prm_side_Info(HANDLE_PLC_ENC_EVS hPlc_Ext, Encoder_State_fx *st);
void __wrap_enc_prm_side_Info(HANDLE_PLC_ENC_EVS hPlc_Ext, Encoder_State_fx *st)
{
    int record = wanted("gplc_side");
    if (record) {
        BEFORE_START
        if (hPlc_Ext != &st->plcExt) { fprintf(stderr, "enc_prm_side_Info arguments are not the encoder's own\n"); exit(3); }
        rd_record_cldfb(st);
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_enc_prm_side_Info(hPlc_Ext, st);
    if (record) { arrow(); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st); end_line(); out_end(); finished(); }
}

void __real_gPLC_encInfo(HANDLE_PLC_ENC_EVS self, Word32 modeBitrate, Word16 modeBandwidth, Word16 old_clas, Word16 coder_type);
void __wrap_gPLC_encInfo(HANDLE_PLC_ENC_EVS self, Word32 modeBitrate, Word16 modeBandwidth, Word16 old_clas, Word16 coder_type)
{
    int record = wanted("gplc_info");
    if (record) {
        BEFORE_START
        put1("bitrate", modeBitrate); put1("bandwidth", modeBandwidth); put1("old_clas", old_clas); put1("coder_type", coder_type);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_gPLC_encInfo(self, modeBitrate, modeBandwidth, old_clas, coder_type);
    if (record) { arrow(); put1("enable", self->enableGplc); put1("n_bits", self->nBits); put1("calc_onlylsf", self->calcOnlylsf); end_line(); out_end(); finished(); }
}

int main(int argc, char **argv)
{
    if (argc < 7 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run FUNCTION STRIDE MAX_RECORDS EVS_cod-arguments\n");
        return 2;
    }
    capture_function = argv[2];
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
