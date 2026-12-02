/* build-flags: -Wl,--wrap=core_encode_twodiv -Wl,--wrap=core_signal_analysis_high_bitrate -Wl,--wrap=QuantizeSpectrum -Wl,--wrap=ShapeSpectrum -Wl,--wrap=TNSAnalysis -Wl,--wrap=tcx_arith_encode_envelope -Wl,--wrap=SFM_Cal -Wl,--wrap=lpc_quantization -Wl,--wrap=enc_prm -Wl,--wrap=encode_lpc_avq -Wl,--wrap=DetectTnsFilt -Wl,--wrap=EncodeTnsData */
/* Captures the calls the reference encoder makes to the TCX-only core (core_enc_2div.c, ext_sig_ana.c),
 * to the TNS analysis, to QuantizeSpectrum / ShapeSpectrum (cod_tcx.c), to the LPC-shaped arithmetic
 * coder (arith_coder_enc.c) and to SFM_Cal, from a real run of the unchanged reference encoder
 * (lib_enc/encoder.c compiled in as `reference_encoder_main`), so the Rust ports are proven on the inputs
 * and states the encoder actually produces.
 *
 *   fn_enc_tcx2_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION (optionally with a `_rare` suffix, see below) is one of csahb (core_signal_analysis_high_bitrate), quantize (QuantizeSpectrum), shape
 * (ShapeSpectrum), tns (TNSAnalysis), tns_detect (DetectTnsFilt), tns_encode (EncodeTnsData), arith
 * (tcx_arith_encode_envelope), sfm (SFM_Cal), twodiv (the TCX run of core_encode_twodiv: from the state
 * after lpc_quantization to the state entering enc_prm), twodiv_full (the whole of core_encode_twodiv),
 * enc_prm (the whole of enc_prm for the frames
 * whose LPC indices are not algebraic), enc_prm_payload (enc_prm of the other frames, from the state
 * after encode_lpc_avq on), or `summary` (one short line per core_encode_twodiv / QuantizeSpectrum
 * call). Every STRIDE-th call is recorded up to MAX_RECORDS records,
 * one line each, `inputs -> outputs` in the format of harness.h: the whole encoder state before (` in.`)
 * and after (` st.`) the call where the function takes the state, every input and output buffer, and the
 * hidden STL `Carry` flag. */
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

/* `FUNCTION_rare` records only the calls of a core_encode_twodiv frame that is not an ordinary
 * TCX-20 frame after a TCX frame with the ALDO windows (a TCX-10 frame, the frame after ACELP, any other
 * overlap), which a stride would hardly ever hit */
static int rare_only = 0, rare_frame = 1;

static int wanted(const char *name)
{
    int record;
    if (strcmp(capture_function, name)) return 0;
    if (rare_only && !rare_frame) return 0;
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

static void check_own(const Encoder_State_fx *st, const TCX_config *tcx_cfg, const LPD_state *LPDmem, const char *what)
{
    if (tcx_cfg != &st->tcx_cfg || (LPDmem != NULL && LPDmem != &st->LPDmem)) {
        fprintf(stderr, "%s arguments are not the encoder's own\n", what);
        exit(3);
    }
}

/* ---------------- core_signal_analysis_high_bitrate ---------------- */

/* what the twodiv capture needs from the analysis' outputs */
static int in_twodiv = 0;
static Word16 *twodiv_aw, *twodiv_q_new, *twodiv_shift, twodiv_coder_type;
static Word16 *an_tns_size, *an_tns_bits, *an_ltp_bits, *an_param_core, *an_spectrum_e;
static Word32 *an_spectrum;
static char *twodiv_inputs = NULL;
static size_t twodiv_inputs_length = 0;

void __real_core_signal_analysis_high_bitrate(const Word16 *new_samples, const Word16 T_op[3], const Word16 voicing[3], const Word16 pitch[2], Word16 Aw[NB_SUBFR16k*(M+1)], Word16 lsp_new[], Word16 lsp_mid[], Encoder_State_fx *st, Word16 pTnsSize[], Word16 pTnsBits[], Word16 param_core[], Word16 *ltpBits, Word16 L_frame, Word16 L_frameTCX, Word32 **spectrum, Word16 *spectrum_e, Word16 *Q_new, Word16 *shift);
void __wrap_core_signal_analysis_high_bitrate(const Word16 *new_samples, const Word16 T_op[3], const Word16 voicing[3], const Word16 pitch[2], Word16 Aw[NB_SUBFR16k*(M+1)], Word16 lsp_new[], Word16 lsp_mid[], Encoder_State_fx *st, Word16 pTnsSize[], Word16 pTnsBits[], Word16 param_core[], Word16 *ltpBits, Word16 L_frame, Word16 L_frameTCX, Word32 **spectrum, Word16 *spectrum_e, Word16 *Q_new, Word16 *shift)
{
    int record = wanted("csahb");
    /* the callers' locals are uninitialised; the outputs the analysis does not write stay zero */
    memset(param_core, 0, sizeof(Word16) * 2 * NPRM_DIV);
    memset(spectrum[0], 0, sizeof(Word32) * N_MAX);
    memset(spectrum_e, 0, sizeof(Word16) * 2);
    memset(lsp_new, 0, sizeof(Word16) * M);
    memset(lsp_mid, 0, sizeof(Word16) * M);
    memset(pTnsSize, 0, sizeof(Word16) * 2);
    memset(pTnsBits, 0, sizeof(Word16) * 2);
    if (in_twodiv) {
        an_tns_size = pTnsSize; an_tns_bits = pTnsBits; an_ltp_bits = ltpBits; an_param_core = param_core;
        an_spectrum_e = spectrum_e; an_spectrum = spectrum[0];
    }
    if (record) {
        BEFORE_START
        rd_record_cldfb(st);
        put16("new_samples", new_samples, L_frame); put16("t_op", T_op, 3); put16("voicing", voicing, 3); put16("pitch", pitch, 3);
        put1("l_frame", L_frame); put1("l_frame_tcx", L_frameTCX); put1("ltp_bits", *ltpBits);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_core_signal_analysis_high_bitrate(new_samples, T_op, voicing, pitch, Aw, lsp_new, lsp_mid, st, pTnsSize, pTnsBits, param_core, ltpBits, L_frame, L_frameTCX, spectrum, spectrum_e, Q_new, shift);
    if (record) {
        arrow();
        put16("lsp_new", lsp_new, M); put16("lsp_mid", lsp_mid, M); put16("tns_size", pTnsSize, 2); put16("tns_bits", pTnsBits, 2);
        put16("param_core", param_core, 2 * NPRM_DIV); put1("ltp_bits", *ltpBits);
        put32("spectrum", spectrum[0], N_MAX); put16("spectrum_e", spectrum_e, 2); put1("q_new", *Q_new);
        put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
        end_line(); out_end(); finished();
    }
}

/* ---------------- QuantizeSpectrum ---------------- */

void __real_QuantizeSpectrum(TCX_config *tcx_cfg, Word16 A[], Word16 Aqind[], Word16 gainlpc[], Word16 gainlpc_e[], Word16 synth[], Word16 L_frame_glob, Word16 L_frameTCX_glob, Word16 L_spec, Word16 nb_bits, Word8 tcxonly, Word32 spectrum[], Word16 *spectrum_e, STnsData *pTnsData, Word8 fUseTns, Word16 tnsSize, LPD_state *LPDmem, Word16 prm[], Word16 frame_cnt, Encoder_State_fx *st, CONTEXT_HM_CONFIG *hm_cfg);
void __wrap_QuantizeSpectrum(TCX_config *tcx_cfg, Word16 A[], Word16 Aqind[], Word16 gainlpc[], Word16 gainlpc_e[], Word16 synth[], Word16 L_frame_glob, Word16 L_frameTCX_glob, Word16 L_spec, Word16 nb_bits, Word8 tcxonly, Word32 spectrum[], Word16 *spectrum_e, STnsData *pTnsData, Word8 fUseTns, Word16 tnsSize, LPD_state *LPDmem, Word16 prm[], Word16 frame_cnt, Encoder_State_fx *st, CONTEXT_HM_CONFIG *hm_cfg)
{
    /* quantize_twodiv: only the calls of core_encode_twodiv; quantize: the others */
    int record = 0;
    if (!strcmp(capture_function, "quantize") && !in_twodiv) record = wanted("quantize");
    else if (!strcmp(capture_function, "quantize_twodiv") && in_twodiv) record = wanted("quantize_twodiv");
    if (!strcmp(capture_function, "summary")) {
        out_begin();
        printf("quantize l_frame=%d l_frame_tcx=%d l_spec=%d nb_bits=%d tcxonly=%d igf=%d tns_allowed=%d use_tns=%d ari=%d plc_wave=%d last_core=%d last_overlap=%d curr_overlap=%d brate=%d bwidth=%d ctx_hm=%d frame_cnt=%d resq=%d ltp=%d twodiv=%d\n", (int)L_frame_glob, (int)L_frameTCX_glob, (int)L_spec, (int)nb_bits, (int)tcxonly, (int)st->igf, (int)tcx_cfg->fIsTNSAllowed, (int)fUseTns, (int)st->tcx_lpc_shaped_ari, (int)st->enablePlcWaveadjust, (int)st->last_core_fx, (int)tcx_cfg->tcx_last_overlap_mode, (int)tcx_cfg->tcx_curr_overlap_mode, (int)st->total_brate_fx, (int)st->bwidth_fx, (int)tcx_cfg->ctx_hm, (int)frame_cnt, (int)tcx_cfg->resq, (int)st->tcxltp, in_twodiv);
        out_end();
    }
    if (record) {
        BEFORE_START
        check_own(st, tcx_cfg, LPDmem, "QuantizeSpectrum");
        rd_record_cldfb(st);
        put16("a", A, M + 1); put1("has_aqind", Aqind != NULL);
        if (Aqind != NULL) put16("aqind", Aqind, M + 1);
        put16("gainlpc", gainlpc, FDNS_NPTS); put16("gainlpc_e", gainlpc_e, FDNS_NPTS);
        put1("synth_at", synth - st->synth);
        put1("l_frame_glob", L_frame_glob); put1("l_frame_tcx_glob", L_frameTCX_glob); put1("l_spec", L_spec);
        put1("nb_bits", nb_bits); put1("tcxonly", tcxonly);
        put32("spectrum", spectrum, N_MAX); put1("spectrum_e", *spectrum_e);
        put1("tns_index", pTnsData - st->tnsData); put1("f_use_tns", fUseTns); put1("tns_size", tnsSize);
        put16("prm", prm, NPRM_DIV); put1("frame_cnt", frame_cnt);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    /* the reference leaves the counts of an unconfigured model as stack garbage; nothing reads them until
     * ConfigureContextHm has set them, so a known start changes no behaviour */
    hm_cfg->numPeakIndices = 0; hm_cfg->numHoleIndices = 0;
    __real_QuantizeSpectrum(tcx_cfg, A, Aqind, gainlpc, gainlpc_e, synth, L_frame_glob, L_frameTCX_glob, L_spec, nb_bits, tcxonly, spectrum, spectrum_e, pTnsData, fUseTns, tnsSize, LPDmem, prm, frame_cnt, st, hm_cfg);
    if (record) {
        int used = hm_cfg->numPeakIndices + hm_cfg->numHoleIndices + 1;
        arrow();
        put1("spectrum_e", *spectrum_e); put32("spectrum", spectrum, N_MAX); put16("prm", prm, NPRM_DIV);
        put1("hm_peaks", hm_cfg->numPeakIndices); put1("hm_holes", hm_cfg->numHoleIndices);
        put16("hm_index", hm_cfg->indexBuffer, used);
        put16("signs", hm_cfg->indexBuffer, L_spec);
        put16("synth", synth, L_frame_glob);
        put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
        end_line(); out_end(); finished();
    }
}

/* ---------------- ShapeSpectrum ---------------- */

void __real_ShapeSpectrum(TCX_config *tcx_cfg, Word16 A[], Word16 gainlpc[], Word16 gainlpc_e[], Word16 L_frame_glob, Word16 L_spec, Word32 spectrum[], Word8 pfUseTns, Encoder_State_fx *st);
void __wrap_ShapeSpectrum(TCX_config *tcx_cfg, Word16 A[], Word16 gainlpc[], Word16 gainlpc_e[], Word16 L_frame_glob, Word16 L_spec, Word32 spectrum[], Word8 pfUseTns, Encoder_State_fx *st)
{
    int record = wanted("shape");
    if (record) {
        BEFORE_START
        check_own(st, tcx_cfg, NULL, "ShapeSpectrum");
        rd_record_cldfb(st);
        put16("a", A, M + 1); put1("l_frame_glob", L_frame_glob); put1("l_spec", L_spec);
        put32("spectrum", spectrum, N_MAX); put1("pf_use_tns", pfUseTns);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_ShapeSpectrum(tcx_cfg, A, gainlpc, gainlpc_e, L_frame_glob, L_spec, spectrum, pfUseTns, st);
    if (record) {
        arrow();
        put16("gainlpc", gainlpc, FDNS_NPTS); put16("gainlpc_e", gainlpc_e, FDNS_NPTS); put32("spectrum", spectrum, N_MAX);
        put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
        end_line(); out_end(); finished();
    }
}

/* ---------------- TNSAnalysis, DetectTnsFilt, EncodeTnsData ---------------- */

void __real_TNSAnalysis(TCX_config *tcx_cfg, Word16 L_frame, Word16 L_spec, Word16 tcxMode, Word8 isAfterACELP, Word32 spectrum[], STnsData *pTnsData, Word8 *pfUseTns, Word16 *predictionGain);
void __wrap_TNSAnalysis(TCX_config *tcx_cfg, Word16 L_frame, Word16 L_spec, Word16 tcxMode, Word8 isAfterACELP, Word32 spectrum[], STnsData *pTnsData, Word8 *pfUseTns, Word16 *predictionGain)
{
    int record = wanted("tns");
    Encoder_State_fx *st = (Encoder_State_fx *)((char *)tcx_cfg - offsetof(Encoder_State_fx, tcx_cfg));
    if (record) {
        BEFORE_START
        rd_record_cldfb(st);
        put1("l_frame", L_frame); put1("l_spec", L_spec); put1("tcx_mode", tcxMode); put1("after_acelp", isAfterACELP);
        put1("tns_index", pTnsData - st->tnsData); put1("use_tns_index", pfUseTns - st->fUseTns);
        put1("has_gain", predictionGain != NULL);
        if (predictionGain != NULL) put1("gain_index", predictionGain == &st->hIGFEnc.tns_predictionGain ? 1 : 0);
        put32("spectrum", spectrum, N_MAX);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_TNSAnalysis(tcx_cfg, L_frame, L_spec, tcxMode, isAfterACELP, spectrum, pTnsData, pfUseTns, predictionGain);
    if (record) {
        arrow(); put32("spectrum", spectrum, N_MAX);
        put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
        end_line(); out_end(); finished();
    }
}

static void put_tns_config(const STnsConfig *config)
{
    put1("max_order", config->maxOrder); put1("n_max_filters", config->nMaxFilters);
    put16("borders", config->iFilterBorders, 3);
    for (int i = 0; i < config->nMaxFilters; i++) {
        char name[32];
        sprintf(name, "param%d", i);
        Word16 parameters[4] = {config->pTnsParameters[i].startLineFrequency, config->pTnsParameters[i].nSubdivisions, config->pTnsParameters[i].minPredictionGain, config->pTnsParameters[i].minAvgSqrCoef};
        put16(name, parameters, 4);
    }
}

static void put_tns_data(const char *name, const STnsData *data)
{
    char key[32];
    put1(name, data->nFilters);
    for (int i = 0; i < TNS_MAX_NUM_OF_FILTERS; i++) {
        Word16 values[3 + TNS_MAX_FILTER_ORDER];
        values[0] = data->filter[i].spectrumLength; values[1] = data->filter[i].order;
        values[2] = data->filter[i].predictionGain;
        for (int k = 0; k < TNS_MAX_FILTER_ORDER; k++) values[3 + k] = data->filter[i].coefIndex[k];
        sprintf(key, "%s_f%d", name, i);
        put16(key, values, 3 + TNS_MAX_FILTER_ORDER);
        sprintf(key, "%s_c%d", name, i);
        put1(key, data->filter[i].avgSqrCoef);
    }
}

Word16 __real_DetectTnsFilt(STnsConfig const *pTnsConfig, Word32 const pSpectrum[], STnsData *pTnsData, Word16 *predictionGain);
Word16 __wrap_DetectTnsFilt(STnsConfig const *pTnsConfig, Word32 const pSpectrum[], STnsData *pTnsData, Word16 *predictionGain)
{
    int record = wanted("tns_detect");
    Word16 result;
    if (record) {
        BEFORE_START
        put_tns_config(pTnsConfig); put32("spectrum", pSpectrum, N_MAX); put1("has_gain", predictionGain != NULL);
        BEFORE_END
        EMIT_BEFORE
    }
    result = __real_DetectTnsFilt(pTnsConfig, pSpectrum, pTnsData, predictionGain);
    if (record) {
        arrow(); put1("result", result); put_tns_data("data", pTnsData);
        if (predictionGain != NULL) put1("gain", *predictionGain);
        end_line(); out_end(); finished();
    }
    return result;
}

Word16 __real_EncodeTnsData(STnsConfig const *pTnsConfig, STnsData const *pTnsData, Word16 *stream, Word16 *pnSize, Word16 *pnBits);
Word16 __wrap_EncodeTnsData(STnsConfig const *pTnsConfig, STnsData const *pTnsData, Word16 *stream, Word16 *pnSize, Word16 *pnBits)
{
    int record = wanted("tns_encode");
    Word16 result;
    if (record) {
        BEFORE_START
        put_tns_config(pTnsConfig); put_tns_data("data", pTnsData);
        BEFORE_END
        EMIT_BEFORE
    }
    result = __real_EncodeTnsData(pTnsConfig, pTnsData, stream, pnSize, pnBits);
    if (record) {
        arrow(); put1("result", result); put1("size", *pnSize); put1("bits", *pnBits);
        put16("stream", stream, *pnSize);
        end_line(); out_end(); finished();
    }
    return result;
}

/* ---------------- tcx_arith_encode_envelope ---------------- */

void __real_tcx_arith_encode_envelope(Word32 spectrum[], Word16 *spectrum_e, Word16 signs[], Word16 L_frame, Word16 L_spec, Encoder_State_fx *st, const Word16 A_ind[], Word16 target_bits, Word16 prm[], Word8 use_hm, Word16 prm_hm[], Word16 tcxltp_pitch, Word16 *arith_bits, Word16 *signaling_bits, Word16 *nf_seed, Word16 low_complexity);
void __wrap_tcx_arith_encode_envelope(Word32 spectrum[], Word16 *spectrum_e, Word16 signs[], Word16 L_frame, Word16 L_spec, Encoder_State_fx *st, const Word16 A_ind[], Word16 target_bits, Word16 prm[], Word8 use_hm, Word16 prm_hm[], Word16 tcxltp_pitch, Word16 *arith_bits, Word16 *signaling_bits, Word16 *nf_seed, Word16 low_complexity)
{
    int record = wanted("arith");
    int prm_length = target_bits + 32 < 1200 ? target_bits + 32 : 1200;
    if (record) {
        BEFORE_START
        rd_record_cldfb(st);
        put1("l_frame", L_frame); put1("l_spec", L_spec); put16("a_ind", A_ind, M + 1); put1("target_bits", target_bits);
        put1("use_hm", use_hm); put16("prm_hm", prm_hm, 3); put1("tcxltp_pitch", tcxltp_pitch); put1("low_complexity", low_complexity);
        put32("spectrum", spectrum, N_MAX); put1("spectrum_e", *spectrum_e); put1("prm_length", prm_length);
        put16("prm", prm, prm_length);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    __real_tcx_arith_encode_envelope(spectrum, spectrum_e, signs, L_frame, L_spec, st, A_ind, target_bits, prm, use_hm, prm_hm, tcxltp_pitch, arith_bits, signaling_bits, nf_seed, low_complexity);
    if (record) {
        arrow();
        put32("spectrum", spectrum, N_MAX); put1("spectrum_e", *spectrum_e); put16("signs", signs, L_spec);
        put16("prm", prm, prm_length); put16("prm_hm", prm_hm, 3);
        put1("arith_bits", *arith_bits); put1("signaling_bits", *signaling_bits); put1("nf_seed", *nf_seed);
        put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
        end_line(); out_end(); finished();
    }
}

/* ---------------- SFM_Cal ---------------- */

Word32 __real_SFM_Cal(Word32 magn[], Word16 n);
Word32 __wrap_SFM_Cal(Word32 magn[], Word16 n)
{
    int record = wanted("sfm");
    Word32 result;
    if (record) {
        BEFORE_START
        put1("n", n); put32("magn", magn, n);
        BEFORE_END
        EMIT_BEFORE
    }
    result = __real_SFM_Cal(magn, n);
    if (record) { arrow(); put1("result", result); end_line(); out_end(); finished(); }
    return result;
}

/* ---------------- core_encode_twodiv: the TCX run ---------------- */

static Encoder_State_fx *twodiv_state;
static int twodiv_recording = 0;
static int twodiv_summary = 0;

void __real_core_encode_twodiv(const Word16 new_samples[], Encoder_State_fx *st, const Word16 coder_type, const Word16 pitch[3], const Word16 voicing[3], Word16 Aw[NB_SUBFR16k*(M+1)], Word16 *Q_new, Word16 *shift);
void __wrap_core_encode_twodiv(const Word16 new_samples[], Encoder_State_fx *st, const Word16 coder_type, const Word16 pitch[3], const Word16 voicing[3], Word16 Aw[NB_SUBFR16k*(M+1)], Word16 *Q_new, Word16 *shift)
{
    rare_frame = !(st->core_fx == TCX_20_CORE || st->tcxMode == TCX_20) || st->tcxMode != TCX_20 || st->last_core_fx != TCX_20_CORE ||
                 st->tcx_cfg.tcx_last_overlap_mode != ALDO_WINDOW || st->tcx_cfg.tcx_curr_overlap_mode != ALDO_WINDOW;
    twodiv_recording = wanted("twodiv");
    if (!strcmp(capture_function, "summary")) {
        out_begin();
        printf("twodiv tcx_mode=%d last_core=%d last_overlap=%d curr_overlap=%d igf=%d tns_allowed=%d ltp=%d brate=%d bwidth=%d l_frame=%d plc_wave=%d\n", (int)st->tcxMode, (int)st->last_core_fx, (int)st->tcx_cfg.tcx_last_overlap_mode, (int)st->tcx_cfg.tcx_curr_overlap_mode, (int)st->igf, (int)st->tcx_cfg.fIsTNSAllowed, (int)st->tcxltp, (int)st->total_brate_fx, (int)st->bwidth_fx, (int)st->L_frame_fx, (int)st->enablePlcWaveadjust);
        out_end();
    }
    twodiv_state = st; twodiv_aw = Aw; twodiv_q_new = Q_new; twodiv_shift = shift; twodiv_coder_type = coder_type;
    {
        int full = wanted("twodiv_full");
        if (full) {
            BEFORE_START
            rd_record_cldfb(st);
            put16("new_samples", new_samples, st->L_frame_fx); put1("coder_type", coder_type);
            put16("pitch", pitch, 3); put16("voicing", voicing, 3); put16("aw", Aw, NB_SUBFR16k * (M + 1));
            put1("q_new", *Q_new); put1("shift", *shift);
            put_flags("");
            rd_dump_EncoderState(" in.", st);
            BEFORE_END
            EMIT_BEFORE
        }
        in_twodiv = 1;
        __real_core_encode_twodiv(new_samples, st, coder_type, pitch, voicing, Aw, Q_new, shift);
        in_twodiv = 0;
        if (full) {
            arrow(); put1("q_new", *Q_new); put1("shift", *shift); put16("aw", Aw, NB_SUBFR16k * (M + 1));
            put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
            end_line(); out_end(); finished();
        }
    }
}

void __real_lpc_quantization(Encoder_State_fx *st, const Word16 core, const Word16 lpcQuantization, const Word16 lsfold_q[], const Word16 lsp[], const Word16 lspmid[], Word16 lsp_q[], Word16 lsf_q[], Word16 lspmid_q[], Word16 lspq_ind[], Word16 clip_var[], Word16 mem_MA[], Word16 mem_AR[], const Word8 narrowBand, const Word16 coder_type, const Word8 acelp_midLpc, Word16 param_lpc[], Word16 nbits_lpc[], Word16 *bits_param_lpc, Word16 *no_param_lpc, Word16 *seed_acelp, Word32 *Bin_Ener, Word32 *Bin_Ener_old, const Word16 Q_ener);
void __wrap_lpc_quantization(Encoder_State_fx *st, const Word16 core, const Word16 lpcQuantization, const Word16 lsfold_q[], const Word16 lsp[], const Word16 lspmid[], Word16 lsp_q[], Word16 lsf_q[], Word16 lspmid_q[], Word16 lspq_ind[], Word16 clip_var[], Word16 mem_MA[], Word16 mem_AR[], const Word8 narrowBand, const Word16 coder_type, const Word8 acelp_midLpc, Word16 param_lpc[], Word16 nbits_lpc[], Word16 *bits_param_lpc, Word16 *no_param_lpc, Word16 *seed_acelp, Word32 *Bin_Ener, Word32 *Bin_Ener_old, const Word16 Q_ener)
{
    int record = in_twodiv && twodiv_recording;
    if (in_twodiv) memset(nbits_lpc, 0, sizeof(Word16) * 2);
    __real_lpc_quantization(st, core, lpcQuantization, lsfold_q, lsp, lspmid, lsp_q, lsf_q, lspmid_q, lspq_ind, clip_var, mem_MA, mem_AR, narrowBand, coder_type, acelp_midLpc, param_lpc, nbits_lpc, bits_param_lpc, no_param_lpc, seed_acelp, Bin_Ener, Bin_Ener_old, Q_ener);
    if (record) {
        FILE *saved = stdout;
        FILE *memory;
        free(twodiv_inputs); twodiv_inputs = NULL; twodiv_inputs_length = 0;
        memory = open_memstream(&twodiv_inputs, &twodiv_inputs_length);
        fflush(stdout);
        stdout = memory;
        rd_record_cldfb(st);
        put16("lsp_q", lsp_q, M); put16("lsf_q", lsf_q, M); put16("lspmid_q", lspmid_q, M); put16("nbits_lpc", nbits_lpc, 2);
        put16("tns_size", an_tns_size, 2); put16("tns_bits", an_tns_bits, 2); put1("ltp_bits", *an_ltp_bits);
        put16("aw", twodiv_aw, NB_SUBFR16k * (M + 1)); put1("q_new", *twodiv_q_new); put1("shift", *twodiv_shift);
        put16("param_core", an_param_core, 2 * NPRM_DIV); put32("spectrum", an_spectrum, N_MAX); put16("spectrum_e", an_spectrum_e, 2);
        put1("coder_type", twodiv_coder_type);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        fflush(stdout);
        fclose(memory);
        stdout = saved;
    }
}

/* enc_prm: the state around it */
static int prm_whole = 0, prm_payload = 0;
static Word16 *prm_param, prm_bits_entry, prm_bits_header, prm_l_frame, prm_nbits_lpc;
static CONTEXT_HM_CONFIG *prm_hm_cfg;
static char *prm_inputs = NULL;
static size_t prm_inputs_length = 0;

/* The model of a frame that does not use one is unconfigured: its counts are stack garbage, which
 * nothing reads (the flag that selects it is off), so they are recorded as zero. */
static void put_hm_windows(Encoder_State_fx *st, CONTEXT_HM_CONFIG *hm_cfg)
{
    int windows = st->core_fx == TCX_10_CORE ? 2 : 1;
    put1("windows", windows);
    for (int k = 0; k < windows; k++) {
        char name[32];
        int valid = st->core_fx != ACELP_CORE && hm_cfg != NULL && hm_cfg[k].numPeakIndices >= 0 && hm_cfg[k].numHoleIndices >= 0 &&
                    hm_cfg[k].numPeakIndices + hm_cfg[k].numHoleIndices <= N_MAX;
        int used = valid ? hm_cfg[k].numPeakIndices + hm_cfg[k].numHoleIndices + 1 : 1;
        Word16 zero = 0;
        if (!valid) {
            sprintf(name, "hm%d_peaks", k); put1(name, 0);
            sprintf(name, "hm%d_holes", k); put1(name, 0);
            sprintf(name, "hm%d_index", k); put16(name, &zero, 1);
            continue;
        }
        sprintf(name, "hm%d_peaks", k); put1(name, hm_cfg[k].numPeakIndices);
        sprintf(name, "hm%d_holes", k); put1(name, hm_cfg[k].numHoleIndices);
        sprintf(name, "hm%d_index", k); put16(name, hm_cfg[k].indexBuffer, used);
    }
}

void __real_enc_prm(const Word16 coder_type, Word16 param[], Word16 param_lpc[], Encoder_State_fx *st, Word16 L_Frame, CONTEXT_HM_CONFIG hm_cfg[], Word16 *bits_param_lpc, Word16 no_param_lpc);
void __wrap_enc_prm(const Word16 coder_type, Word16 param[], Word16 param_lpc[], Encoder_State_fx *st, Word16 L_Frame, CONTEXT_HM_CONFIG hm_cfg[], Word16 *bits_param_lpc, Word16 no_param_lpc)
{
    if (in_twodiv && twodiv_recording && twodiv_inputs != NULL) {
        int windows = st->core_fx == TCX_10_CORE ? 2 : 1;
        out_begin();
        fputs(twodiv_inputs, stdout);
        free(twodiv_inputs); twodiv_inputs = NULL;
        arrow();
        put16("param_core", param, 2 * NPRM_DIV); put32("spectrum", an_spectrum, N_MAX); put16("spectrum_e", an_spectrum_e, 2);
        put1("windows", windows);
        for (int k = 0; k < windows; k++) {
            char name[32];
            int used = hm_cfg[k].numPeakIndices + hm_cfg[k].numHoleIndices + 1;
            sprintf(name, "hm%d_peaks", k); put1(name, hm_cfg[k].numPeakIndices);
            sprintf(name, "hm%d_holes", k); put1(name, hm_cfg[k].numHoleIndices);
            sprintf(name, "hm%d_index", k); put16(name, hm_cfg[k].indexBuffer, used);
        }
        put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
        end_line(); out_end();
        twodiv_recording = 0;
        finished();
    }
    if (!in_twodiv) rare_frame = (st->core_fx != ACELP_CORE && st->last_core_fx == ACELP_CORE) || st->core_fx == HQ_CORE;
    prm_whole = st->lpcQuantization == 1 && wanted("enc_prm");
    prm_payload = st->lpcQuantization == 0 && wanted("enc_prm_payload");
    if (prm_whole) {
        BEFORE_START
        rd_record_cldfb(st);
        put1("coder_type", coder_type); put16("param", param, 2 * NPRM_DIV); put16("param_lpc", param_lpc, 12);
        put16("bits_param_lpc", bits_param_lpc, 12); put1("no_param_lpc", no_param_lpc); put1("l_frame", L_Frame);
        put_hm_windows(st, hm_cfg);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        BEFORE_END
        EMIT_BEFORE
    }
    prm_param = param; prm_hm_cfg = hm_cfg; prm_bits_entry = st->nb_bits_tot_fx; prm_l_frame = L_Frame;
    __real_enc_prm(coder_type, param, param_lpc, st, L_Frame, hm_cfg, bits_param_lpc, no_param_lpc);
    if (prm_whole) {
        arrow(); put16("param", param, 2 * NPRM_DIV);
        put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
        end_line(); out_end(); finished();
    }
    if (prm_payload && prm_inputs != NULL) {
        out_begin();
        fputs(prm_inputs, stdout);
        free(prm_inputs); prm_inputs = NULL;
        arrow(); put16("param", param, 2 * NPRM_DIV);
        put_flags(""); rd_record_cldfb(st); rd_dump_EncoderState(" st.", st);
        end_line(); out_end(); finished();
    }
    prm_whole = prm_payload = 0;
}

Word16 __real_encode_lpc_avq(Encoder_State_fx *st, Word16 numlpc, Word16 *param_lpc, Word16 mode);
Word16 __wrap_encode_lpc_avq(Encoder_State_fx *st, Word16 numlpc, Word16 *param_lpc, Word16 mode)
{
    Word16 result;
    prm_bits_header = st->nb_bits_tot_fx;
    result = __real_encode_lpc_avq(st, numlpc, param_lpc, mode);
    if (prm_payload) {
        FILE *saved = stdout;
        FILE *memory;
        free(prm_inputs); prm_inputs = NULL; prm_inputs_length = 0;
        memory = open_memstream(&prm_inputs, &prm_inputs_length);
        fflush(stdout);
        stdout = memory;
        rd_record_cldfb(st);
        put16("param", prm_param, 2 * NPRM_DIV); put1("l_frame", prm_l_frame);
        put1("nbits_start", prm_bits_entry); put1("nbits_header", prm_bits_header - prm_bits_entry); put1("nbits_lpc", result);
        put_hm_windows(st, prm_hm_cfg);
        put_flags("");
        rd_dump_EncoderState(" in.", st);
        fflush(stdout);
        fclose(memory);
        stdout = saved;
    }
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 7 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run FUNCTION STRIDE MAX_RECORDS EVS_cod-arguments\n");
        return 2;
    }
    capture_function = argv[2];
    {
        size_t length = strlen(capture_function);
        if (length > 5 && !strcmp(capture_function + length - 5, "_rare")) {
            char *stripped = strdup(capture_function);
            stripped[length - 5] = 0;
            capture_function = stripped;
            rare_only = 1;
        }
    }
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
