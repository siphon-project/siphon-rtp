/* build-flags: -Wl,--wrap=pitch_ol_fx -Wl,--wrap=find_wsp -Wl,--wrap=correlation_shift_fx -Wl,--wrap=Scale_wsp -Wl,--wrap=Preemph_scaled -Wl,--wrap=Scale_mem_pre_proc -Wl,--wrap=Scale_mem_enc -Wl,--wrap=pit_encode_fx -Wl,--wrap=gp_clip_fx -Wl,--wrap=gp_clip_test_isf_fx -Wl,--wrap=gp_clip_test_gain_pit_fx -Wl,--wrap=lp_filt_exc_enc_fx */
/* The calls the reference encoder makes to the pitch bundle, captured from a real run.
 *
 *   fn_enc_pitch_capture run MAX_FRAMES <EVS_cod arguments>
 *
 * Runs lib_enc/encoder.c unchanged over a conformance vector (compiled in as
 * `reference_encoder_main`, as fn/enc_lockstep.c does) and, through link-time wraps of the
 * functions below, prints one line per call: `call=N <inputs> -> <outputs>`, in the format of
 * enc_pitch.c, the same names for the same fields. `call` is the function's number (CALL_*, mirrored
 * in tests/evs_fn_oracle/enc_pitch_capture.rs). The encoder's own console output is discarded; the
 * run stops after MAX_FRAMES frames (counted in calls of pitch_ol_fx, one per frame).
 *
 * Only calls across object files are seen: pitch_fr4_fx, norm_corr_fx, abs/delta_pit_enc_fx, pit_Q_enc_fx and
 * corr_xy1_fx are called from within their own files, so they are held by their callers here
 * (pit_encode_fx, lp_filt_exc_enc_fx) and by the synthetic corpus of fn/enc_pitch.c.
 */
#include <fcntl.h>
#include <unistd.h>

#include "harness.h"
#include "prot_fx.h"
#include "cnst_fx.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

enum { CALL_PITCH_OL = 1, CALL_FIND_WSP, CALL_CORRELATION_SHIFT, CALL_SCALE_WSP, CALL_PREEMPH_SCALED, CALL_SCALE_MEM_PRE_PROC, CALL_SCALE_MEM_ENC,
       CALL_PIT_ENCODE, CALL_GP_CLIP, CALL_GP_CLIP_TEST_ISF, CALL_GP_CLIP_TEST_GAIN_PIT, CALL_LP_FILT_EXC_ENC };

static int capture_stdout = -1, capture_null = -1;
static long capture_max_frames, capture_frames;

static void capture_begin(int call)
{
    fflush(stdout);
    dup2(capture_stdout, 1);
    put1("call", call);
}

static void capture_end(void)
{
    end_line();
    fflush(stdout);
    dup2(capture_null, 1);
}

static void put_list(const Encoder_State_fx *st)
{
    int first = 1;
    printf(" slot=");
    for (int i = 0; i < MAX_NUM_INDICES; i++) if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%d" : ",%d", i); first = 0; }
    printf(" value=");
    first = 1;
    for (int i = 0; i < MAX_NUM_INDICES; i++) if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%u" : ",%u", (unsigned)st->ind_list_fx[i].value); first = 0; }
    printf(" width=");
    first = 1;
    for (int i = 0; i < MAX_NUM_INDICES; i++) if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%d" : ",%d", st->ind_list_fx[i].nb_bits); first = 0; }
    put1("next_ind", st->next_ind_fx); put1("last_ind", st->last_ind_fx); put1("nb_bits_tot", st->nb_bits_tot_fx);
}

void __real_pitch_ol_fx(Word16 pitch[3], Word16 voicing[3], Word16 *old_pitch, Word16 *old_corr, Word16 corr_shift, Word16 *old_thres, Word16 *delta_pit,
                        Word16 *st_old_wsp2, const Word16 *wsp, Word16 mem_decim2[3], const Word16 relE, const Word16 last_class, const Word16 bwidth, const Word16 Opt_SC_VBR);
void __wrap_pitch_ol_fx(Word16 pitch[3], Word16 voicing[3], Word16 *old_pitch, Word16 *old_corr, Word16 corr_shift, Word16 *old_thres, Word16 *delta_pit,
                        Word16 *st_old_wsp2, const Word16 *wsp, Word16 mem_decim2[3], const Word16 relE, const Word16 last_class, const Word16 bwidth, const Word16 Opt_SC_VBR)
{
    if (capture_frames >= capture_max_frames) { fflush(stdout); exit(0); }
    capture_frames++;
    capture_begin(CALL_PITCH_OL);
    put16("wsp", wsp, L_FRAME + L_LOOK_12k8); put16("st_old_wsp2", st_old_wsp2, (L_WSP_MEM - L_INTERPOL) / OPL_DECIM); put16("mem_decim2", mem_decim2, 3);
    put1("old_pitch", *old_pitch); put1("old_corr", *old_corr); put1("corr_shift", corr_shift); put1("old_thres", *old_thres); put1("delta_pit", *delta_pit);
    put1("relE", relE); put1("last_class", last_class); put1("bwidth", bwidth); put1("sc_vbr", Opt_SC_VBR);
    __real_pitch_ol_fx(pitch, voicing, old_pitch, old_corr, corr_shift, old_thres, delta_pit, st_old_wsp2, wsp, mem_decim2, relE, last_class, bwidth, Opt_SC_VBR);
    arrow(); put16("pitch", pitch, 3); put16("voicing", voicing, 3); put1("old_pitch", *old_pitch); put1("old_corr", *old_corr);
    put1("old_thres", *old_thres); put1("delta_pit", *delta_pit); put16("st_old_wsp2", st_old_wsp2, (L_WSP_MEM - L_INTERPOL) / OPL_DECIM); put16("mem_decim2", mem_decim2, 3);
    capture_end();
}

void __real_find_wsp(const Word16 Az[], const Word16 speech[], Word16 wsp[], Word16 *mem_wsp, const Word16 preemph_fac, const Word16 L_frame, const Word16 lookahead,
                     const Word16 L_subfr, Word16 *Aw, const Word16 gamma, const Word16 nb_subfr);
void __wrap_find_wsp(const Word16 Az[], const Word16 speech[], Word16 wsp[], Word16 *mem_wsp, const Word16 preemph_fac, const Word16 L_frame, const Word16 lookahead,
                     const Word16 L_subfr, Word16 *Aw, const Word16 gamma, const Word16 nb_subfr)
{
    capture_begin(CALL_FIND_WSP);
    put16("az", Az, nb_subfr * (M + 1)); put16("speech", speech - M, M + L_frame + lookahead); put1("mem_wsp", *mem_wsp); put1("preemph_fac", preemph_fac);
    put1("l_frame", L_frame); put1("lookahead", lookahead); put1("gamma", gamma); put1("nb_subfr", nb_subfr);
    __real_find_wsp(Az, speech, wsp, mem_wsp, preemph_fac, L_frame, lookahead, L_subfr, Aw, gamma, nb_subfr);
    arrow(); put16("wsp", wsp, L_frame + lookahead); put1("mem_wsp", *mem_wsp); put16("aw", Aw, nb_subfr * (M + 1));
    capture_end();
}

Word16 __real_correlation_shift_fx(Word16 totalNoise_fx);
Word16 __wrap_correlation_shift_fx(Word16 totalNoise_fx)
{
    capture_begin(CALL_CORRELATION_SHIFT);
    put1("noise", totalNoise_fx);
    Word16 r = __real_correlation_shift_fx(totalNoise_fx);
    arrow(); put1("result", r);
    capture_end();
    return r;
}

void __real_Scale_wsp(Word16 *wsp, Word16 *old_wsp_max, Word16 *shift, Word16 *Q_exp, Word16 *old_wsp_shift, Word16 *old_wsp, Word16 *mem_decim2, Word16 *old_wsp12k8, const Word16 Len_p_look);
void __wrap_Scale_wsp(Word16 *wsp, Word16 *old_wsp_max, Word16 *shift, Word16 *Q_exp, Word16 *old_wsp_shift, Word16 *old_wsp, Word16 *mem_decim2, Word16 *old_wsp12k8, const Word16 Len_p_look)
{
    enum { DECIM = (L_WSP_MEM - L_INTERPOL) / OPL_DECIM };
    capture_begin(CALL_SCALE_WSP);
    put16("wsp", wsp, Len_p_look); put1("old_wsp_max", *old_wsp_max); put1("q_exp", *Q_exp); put1("old_wsp_shift", *old_wsp_shift);
    put16("old_wsp", old_wsp, DECIM); put16("mem_decim2", mem_decim2, 3); put16("old_wsp12k8", old_wsp12k8, L_WSP_MEM); put1("len", Len_p_look);
    __real_Scale_wsp(wsp, old_wsp_max, shift, Q_exp, old_wsp_shift, old_wsp, mem_decim2, old_wsp12k8, Len_p_look);
    arrow(); put16("wsp", wsp - L_WSP_MEM, L_WSP_MEM + Len_p_look); put1("old_wsp_max", *old_wsp_max); put1("shift", *shift); put1("q_exp", *Q_exp);
    put1("old_wsp_shift", *old_wsp_shift); put16("old_wsp", old_wsp, DECIM); put16("mem_decim2", mem_decim2, 3); put16("old_wsp12k8", old_wsp12k8, L_WSP_MEM);
    capture_end();
}

void __real_Preemph_scaled(Word16 new_speech[], Word16 *Q_new, Word16 *mem_preemph, Word16 *Q_max, const Word16 Preemph_factor, const Word16 bits, const Word16 bit1,
                           const Word16 L_Q_mem, const Word16 Lframe, const Word16 last_coder_type, const Word16 Search_scaling);
void __wrap_Preemph_scaled(Word16 new_speech[], Word16 *Q_new, Word16 *mem_preemph, Word16 *Q_max, const Word16 Preemph_factor, const Word16 bits, const Word16 bit1,
                           const Word16 L_Q_mem, const Word16 Lframe, const Word16 last_coder_type, const Word16 Search_scaling)
{
    capture_begin(CALL_PREEMPH_SCALED);
    put16("speech", new_speech, Lframe); put1("q_new", *Q_new); put1("mem_preemph", *mem_preemph); put16("q_max", Q_max, L_Q_mem); put1("factor", Preemph_factor);
    put1("bits", bits); put1("bit1", bit1); put1("lframe", Lframe); put1("last_coder_type", last_coder_type); put1("search", Search_scaling);
    __real_Preemph_scaled(new_speech, Q_new, mem_preemph, Q_max, Preemph_factor, bits, bit1, L_Q_mem, Lframe, last_coder_type, Search_scaling);
    arrow(); put16("speech", new_speech, Lframe); put1("q_new", *Q_new); put1("mem_preemph", *mem_preemph); put16("q_max", Q_max, L_Q_mem);
    capture_end();
}

Word32 __real_Scale_mem_pre_proc(Word16 ini_frame_fx, Word16 Q_exp, Word16 *Q_new, Word16 *old_speech, Word16 *mem_wsp, Word32 *enrO, Word32 *bckr, Word32 *ave_enr,
                                 Word32 *ave_enr2, Word32 *st_fr_bands1, Word32 *st_fr_bands2, Word32 *st_Bin_E_old);
Word32 __wrap_Scale_mem_pre_proc(Word16 ini_frame_fx, Word16 Q_exp, Word16 *Q_new, Word16 *old_speech, Word16 *mem_wsp, Word32 *enrO, Word32 *bckr, Word32 *ave_enr,
                                 Word32 *ave_enr2, Word32 *st_fr_bands1, Word32 *st_fr_bands2, Word32 *st_Bin_E_old)
{
    static Word16 no_speech[L_INP_MEM];
    capture_begin(CALL_SCALE_MEM_PRE_PROC);
    put1("ini_frame", ini_frame_fx); put1("q_exp", Q_exp); put1("q_new", *Q_new); put1("use_old_speech", old_speech != NULL); put16("old_speech", old_speech ? old_speech : no_speech, L_INP_MEM);
    put1("mem_wsp", *mem_wsp);
    put32("enr_o", enrO, NB_BANDS); put32("bckr", bckr, NB_BANDS); put32("ave_enr", ave_enr, NB_BANDS); put32("ave_enr2", ave_enr2, NB_BANDS);
    put32("bands1", st_fr_bands1, NB_BANDS); put32("bands2", st_fr_bands2, NB_BANDS); put32("bin_e", st_Bin_E_old, L_FFT / 2);
    Word32 e_min = __real_Scale_mem_pre_proc(ini_frame_fx, Q_exp, Q_new, old_speech, mem_wsp, enrO, bckr, ave_enr, ave_enr2, st_fr_bands1, st_fr_bands2, st_Bin_E_old);
    arrow(); put1("e_min", e_min); put1("q_new", *Q_new); put16("old_speech", old_speech ? old_speech : no_speech, L_INP_MEM); put1("mem_wsp", *mem_wsp);
    put32("enr_o", enrO, NB_BANDS); put32("bckr", bckr, NB_BANDS); put32("ave_enr", ave_enr, NB_BANDS); put32("ave_enr2", ave_enr2, NB_BANDS);
    put32("bands1", st_fr_bands1, NB_BANDS); put32("bands2", st_fr_bands2, NB_BANDS); put32("bin_e", st_Bin_E_old, L_FFT / 2);
    capture_end();
    return e_min;
}

void __real_Scale_mem_enc(Word16 Q_exp, Word16 *old_speech16k, Word16 *old_exc, Word16 *old_bwe_exc, Word16 *mem_w0, Word16 *mem_syn, Word16 *mem_syn2,
                          Word16 *mem_deemp_preQ_fx, Word16 *last_exc_dct_in, Word16 *old_input_lp);
void __wrap_Scale_mem_enc(Word16 Q_exp, Word16 *old_speech16k, Word16 *old_exc, Word16 *old_bwe_exc, Word16 *mem_w0, Word16 *mem_syn, Word16 *mem_syn2,
                          Word16 *mem_deemp_preQ_fx, Word16 *last_exc_dct_in, Word16 *old_input_lp)
{
    enum { LP = 173 };
    capture_begin(CALL_SCALE_MEM_ENC);
    put1("q_exp", Q_exp); put16("old_speech16k", old_speech16k, L_INP_MEM); put16("old_exc", old_exc, L_EXC_MEM); put16("old_bwe_exc", old_bwe_exc, PIT16k_MAX * 2);
    put1("mem_w0", *mem_w0); put16("mem_syn", mem_syn, M); put16("mem_syn2", mem_syn2, M); put1("mem_deemp", *mem_deemp_preQ_fx);
    put16("last_exc_dct_in", last_exc_dct_in, L_FRAME); put16("old_input_lp", old_input_lp, LP);
    __real_Scale_mem_enc(Q_exp, old_speech16k, old_exc, old_bwe_exc, mem_w0, mem_syn, mem_syn2, mem_deemp_preQ_fx, last_exc_dct_in, old_input_lp);
    arrow(); put16("old_speech16k", old_speech16k, L_INP_MEM); put16("old_exc", old_exc, L_EXC_MEM); put16("old_bwe_exc", old_bwe_exc, PIT16k_MAX * 2);
    put1("mem_w0", *mem_w0); put16("mem_syn", mem_syn, M); put16("mem_syn2", mem_syn2, M); put1("mem_deemp", *mem_deemp_preQ_fx);
    put16("last_exc_dct_in", last_exc_dct_in, L_FRAME); put16("old_input_lp", old_input_lp, LP);
    capture_end();
}

Word16 __real_pit_encode_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 Opt_AMR_WB, const Word16 L_frame, const Word16 coder_type, Word16 *limit_flag,
                            const Word16 i_subfr, Word16 *exc, const Word16 L_subfr, const Word16 *T_op, Word16 *T0_min, Word16 *T0_max, Word16 *T0, Word16 *T0_frac,
                            const Word16 *h1, const Word16 *xn);
Word16 __wrap_pit_encode_fx(Encoder_State_fx *st_fx, const Word32 core_brate, const Word16 Opt_AMR_WB, const Word16 L_frame, const Word16 coder_type, Word16 *limit_flag,
                            const Word16 i_subfr, Word16 *exc, const Word16 L_subfr, const Word16 *T_op, Word16 *T0_min, Word16 *T0_max, Word16 *T0, Word16 *T0_frac,
                            const Word16 *h1, const Word16 *xn)
{
    enum { HISTORY = L_FRAME16k };
    capture_begin(CALL_PIT_ENCODE);
    put1("core_brate", core_brate); put1("opt_amr_wb", Opt_AMR_WB); put1("l_frame", L_frame); put1("coder_type", coder_type); put1("limit_flag", *limit_flag);
    put1("i_subfr", i_subfr); put1("l_subfr", L_subfr); put16("exc", exc - HISTORY, HISTORY + i_subfr + L_subfr); put16("t_op", T_op, 2);
    put1("t0_min", *T0_min); put1("t0_max", *T0_max); put1("t0", *T0); put1("t0_frac", *T0_frac); put16("h1", h1, L_subfr); put16("xn", xn, L_subfr); put_list(st_fx);
    Word16 pitch = __real_pit_encode_fx(st_fx, core_brate, Opt_AMR_WB, L_frame, coder_type, limit_flag, i_subfr, exc, L_subfr, T_op, T0_min, T0_max, T0, T0_frac, h1, xn);
    arrow(); put1("pitch", pitch); put1("limit_flag", *limit_flag); put1("t0_min", *T0_min); put1("t0_max", *T0_max); put1("t0", *T0); put1("t0_frac", *T0_frac); put_list(st_fx);
    capture_end();
    return pitch;
}

Word16 __real_gp_clip_fx(const Word32 core_brate, const Word16 *voicing, const Word16 i_subfr, const Word16 coder_type, const Word16 xn[], Word16 mem[], const Word16 Q_new);
Word16 __wrap_gp_clip_fx(const Word32 core_brate, const Word16 *voicing, const Word16 i_subfr, const Word16 coder_type, const Word16 xn[], Word16 mem[], const Word16 Q_new)
{
    capture_begin(CALL_GP_CLIP);
    put1("core_brate", core_brate); put16("voicing", voicing, 3); put1("i_subfr", i_subfr); put1("coder_type", coder_type); put16("xn", xn, L_SUBFR); put16("mem", mem, 6); put1("q_new", Q_new);
    Word16 r = __real_gp_clip_fx(core_brate, voicing, i_subfr, coder_type, xn, mem, Q_new);
    arrow(); put1("result", r); put16("mem", mem, 6);
    capture_end();
    return r;
}

void __real_gp_clip_test_isf_fx(const Word32 core_brate, const Word16 isf[], Word16 mem[], const Word16 Opt_AMR_WB);
void __wrap_gp_clip_test_isf_fx(const Word32 core_brate, const Word16 isf[], Word16 mem[], const Word16 Opt_AMR_WB)
{
    capture_begin(CALL_GP_CLIP_TEST_ISF);
    put1("core_brate", core_brate); put16("isf", isf, M); put16("mem", mem, 6); put1("opt", Opt_AMR_WB);
    __real_gp_clip_test_isf_fx(core_brate, isf, mem, Opt_AMR_WB);
    arrow(); put16("mem", mem, 6);
    capture_end();
}

void __real_gp_clip_test_gain_pit_fx(const Word32 core_brate, const Word16 gain_pit, Word16 mem[]);
void __wrap_gp_clip_test_gain_pit_fx(const Word32 core_brate, const Word16 gain_pit, Word16 mem[])
{
    capture_begin(CALL_GP_CLIP_TEST_GAIN_PIT);
    put1("core_brate", core_brate); put1("gain_pit", gain_pit); put16("mem", mem, 6);
    __real_gp_clip_test_gain_pit_fx(core_brate, gain_pit, mem);
    arrow(); put16("mem", mem, 6);
    capture_end();
}

Word16 __real_lp_filt_exc_enc_fx(const Word16 codec_mode, const Word32 core_brate, const Word16 Opt_AMR_WB, const Word16 coder_type, const Word16 i_subfr, Word16 *exc,
                                 const Word16 *h1, const Word16 *xn, Word16 *y1, Word16 *xn2, const Word16 L_subfr, const Word16 L_frame, Word16 *g_corr,
                                 const Word16 clip_gain, Word16 *gain_pit, Word16 *lp_flag);
Word16 __wrap_lp_filt_exc_enc_fx(const Word16 codec_mode, const Word32 core_brate, const Word16 Opt_AMR_WB, const Word16 coder_type, const Word16 i_subfr, Word16 *exc,
                                 const Word16 *h1, const Word16 *xn, Word16 *y1, Word16 *xn2, const Word16 L_subfr, const Word16 L_frame, Word16 *g_corr,
                                 const Word16 clip_gain, Word16 *gain_pit, Word16 *lp_flag)
{
    enum { PAD = 8 };
    capture_begin(CALL_LP_FILT_EXC_ENC);
    put1("codec_mode", codec_mode); put1("core_brate", core_brate); put1("opt_amr_wb", Opt_AMR_WB); put1("coder_type", coder_type); put1("i_subfr", i_subfr);
    put16("exc", exc - PAD, PAD + i_subfr + L_subfr + 1); put16("h1", h1, L_subfr); put16("xn", xn, L_subfr); put1("l_subfr", L_subfr); put1("l_frame", L_frame);
    put1("clip_gain", clip_gain); put1("gain_pit", *gain_pit); put1("lp_flag", *lp_flag);
    Word16 select = __real_lp_filt_exc_enc_fx(codec_mode, core_brate, Opt_AMR_WB, coder_type, i_subfr, exc, h1, xn, y1, xn2, L_subfr, L_frame, g_corr, clip_gain, gain_pit, lp_flag);
    arrow(); put1("select", select); put16("exc", exc - PAD, PAD + i_subfr + L_subfr + 1); put16("y1", y1, L_subfr); put16("xn2", xn2, L_subfr); put16("g_corr", g_corr, 4);
    put1("gain_pit", *gain_pit); put1("lp_flag", *lp_flag);
    capture_end();
    return select;
}

int main(int argc, char **argv)
{
    if (argc < 6 || strcmp(argv[1], "run")) { fprintf(stderr, "usage: run MAX_FRAMES EVS_cod-arguments\n"); return 2; }
    capture_max_frames = atol(argv[2]);
    argv[2] = argv[0];
    fflush(stdout);
    capture_stdout = dup(1);
    capture_null = open("/dev/null", O_WRONLY);
    dup2(capture_null, 1);
    reference_encoder_main(argc - 2, argv + 2);
    return 0;
}
