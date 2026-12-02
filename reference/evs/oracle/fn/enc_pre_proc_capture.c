/* build-flags: -Wl,--wrap=pre_proc_fx */
/* The arguments and results of every pre_proc_fx call of a real encoder run (lib_enc/encoder.c,
 * compiled in unchanged as `reference_encoder_main`, as fn/enc_lockstep.c does).
 *
 *   fn_enc_pre_proc_capture run MAX_FRAMES <EVS_cod arguments>
 *
 * One line per call: ` frame=N shift=S -> <every output>` in the format of harness.h (the encoder
 * state itself comes from fn_enc_lockstep, stages 4 and 1, with the same frame number). `inp_16k`
 * says which of the two scratch buffers `*inp` points into and `inp_at` the offset. The scratch
 * buffers old_inp_12k8 / old_inp_16k are only written where pre_proc_fx writes them; the Rust test
 * compares the written part. The encoder's own console output is discarded; the run stops after
 * MAX_FRAMES frames.
 */
#include <fcntl.h>
#include <unistd.h>

#include "harness.h"
#include "prot_fx.h"
#include "cnst_fx.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static int capture_stdout = -1, capture_null = -1;
static long capture_max_frames;

void __real_pre_proc_fx(Encoder_State_fx *st, const Word16 input_frame, const Word16 signal_in[], Word16 old_inp_12k8[], Word16 old_inp_16k[], Word16 **inp,
                        Word16 *sp_aud_decision1, Word16 *sp_aud_decision2, Word32 fr_bands[2*NB_BANDS], Word16 *vad_flag, Word16 *localVAD, Word16 *Etot, Word32 *ener,
                        Word16 pitch[3], Word16 voicing[3], Word16 A[NB_SUBFR16k*(M+1)], Word16 Aw[NB_SUBFR16k*(M+1)], Word16 epsP_h[M+1], Word16 epsP_l[M+1],
                        Word32 epsP[M+1], Word16 lsp_new[M], Word16 lsp_mid[M], Word16 *coder_type, Word16 *sharpFlag, Word16 *vad_hover_flag, Word16 *attack_flag,
                        Word16 *new_inp_resamp16k, Word16 *Voicing_flag, Word32 realBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX],
                        Word32 imagBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], CLDFB_SCALE_FACTOR *cldfbScale, Word16 *old_exc, Word16 *hq_core_type, Word16 *Q_new,
                        Word16 *shift, Word16 *Q_r);
void __wrap_pre_proc_fx(Encoder_State_fx *st, const Word16 input_frame, const Word16 signal_in[], Word16 old_inp_12k8[], Word16 old_inp_16k[], Word16 **inp,
                        Word16 *sp_aud_decision1, Word16 *sp_aud_decision2, Word32 fr_bands[2*NB_BANDS], Word16 *vad_flag, Word16 *localVAD, Word16 *Etot, Word32 *ener,
                        Word16 pitch[3], Word16 voicing[3], Word16 A[NB_SUBFR16k*(M+1)], Word16 Aw[NB_SUBFR16k*(M+1)], Word16 epsP_h[M+1], Word16 epsP_l[M+1],
                        Word32 epsP[M+1], Word16 lsp_new[M], Word16 lsp_mid[M], Word16 *coder_type, Word16 *sharpFlag, Word16 *vad_hover_flag, Word16 *attack_flag,
                        Word16 *new_inp_resamp16k, Word16 *Voicing_flag, Word32 realBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX],
                        Word32 imagBuffer[CLDFB_NO_COL_MAX][CLDFB_NO_CHANNELS_MAX], CLDFB_SCALE_FACTOR *cldfbScale, Word16 *old_exc, Word16 *hq_core_type, Word16 *Q_new,
                        Word16 *shift, Word16 *Q_r)
{
    long number = frame;
    if (number >= capture_max_frames) { fflush(stdout); exit(0); }
    Word16 shift_in = *shift;
    __real_pre_proc_fx(st, input_frame, signal_in, old_inp_12k8, old_inp_16k, inp, sp_aud_decision1, sp_aud_decision2, fr_bands, vad_flag, localVAD, Etot, ener, pitch,
                       voicing, A, Aw, epsP_h, epsP_l, epsP, lsp_new, lsp_mid, coder_type, sharpFlag, vad_hover_flag, attack_flag, new_inp_resamp16k, Voicing_flag,
                       realBuffer, imagBuffer, cldfbScale, old_exc, hq_core_type, Q_new, shift, Q_r);
    fflush(stdout);
    dup2(capture_stdout, 1);
    put1("frame", number); put1("shift", shift_in); put1("input_frame", input_frame);
    arrow();
    put16("old_inp_12k8", old_inp_12k8, L_INP_12k8); put16("old_inp_16k", old_inp_16k, L_INP);
    long at12 = *inp - old_inp_12k8;
    int in12 = at12 >= 0 && at12 < L_INP_12k8;
    put1("inp_16k", !in12); put1("inp_at", in12 ? at12 : (long)(*inp - old_inp_16k));
    put1("sp_aud_decision1", *sp_aud_decision1); put1("sp_aud_decision2", *sp_aud_decision2);
    put32("fr_bands", fr_bands, 2 * NB_BANDS);
    put1("vad_flag", *vad_flag); put1("local_vad", *localVAD); put1("etot", *Etot); put1("ener", *ener);
    put16("pitch", pitch, 3); put16("voicing", voicing, 3);
    put16("a", A, NB_SUBFR16k * (M + 1)); put16("aw", Aw, NB_SUBFR16k * (M + 1));
    put16("eps_p_h", epsP_h, M + 1); put16("eps_p_l", epsP_l, M + 1); put32("eps_p", epsP, M + 1);
    put16("lsp_new", lsp_new, M); put16("lsp_mid", lsp_mid, M);
    put1("coder_type", *coder_type); put1("sharp_flag", *sharpFlag); put1("vad_hover_flag", *vad_hover_flag); put1("attack_flag", *attack_flag);
    put16("new_inp_resamp16k", new_inp_resamp16k, L_FRAME16k); put1("voicing_flag", *Voicing_flag);
    for (int i = 0; i < CLDFB_NO_COL_MAX; i++) { char name[16]; sprintf(name, "real%d", i); put32(name, realBuffer[i], CLDFB_NO_CHANNELS_MAX); }
    for (int i = 0; i < CLDFB_NO_COL_MAX; i++) { char name[16]; sprintf(name, "imag%d", i); put32(name, imagBuffer[i], CLDFB_NO_CHANNELS_MAX); }
    put1("lb_scale", cldfbScale->lb_scale); put1("lb_scale16", cldfbScale->lb_scale16); put1("hb_scale", cldfbScale->hb_scale);
    put1("hq_core_type", *hq_core_type); put1("q_new", *Q_new); put1("shift_out", *shift); put16("q_r", Q_r, 2);
    end_line();
    fflush(stdout);
    dup2(capture_null, 1);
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
