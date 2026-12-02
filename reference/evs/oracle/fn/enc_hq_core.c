/* Function-level oracle for lib_enc/hq_core_enc_fx.c and core_switching_hq_prepare_enc_fx
 * (lib_enc/core_switching_enc_fx.c).
 *
 *   corpus prepare COUNT SEED   core_switching_hq_prepare_enc_fx
 *   corpus core COUNT SEED      hq_core_enc_fx for the low rate HQ core (indices and the state it writes)
 *
 * Built with -DFORCE_TRANSIENT the transient detector is replaced by a value printed as an input, to
 * check the core's own code without the classifier's.
 */
#include "enc_hq_common.h"
#ifndef OVERLAP
/* the overlap mode of the previous frame: the windows exist for these (wtda_fx takes the left window of 2, 3 and 4 only) */
static const int overlap_modes[] = {2, 3, 4};
#define OVERLAP overlap_modes[random_range(0, 2)]
#endif
#ifdef FORCE_TRANSIENT
static Word16 forced_transient;
#define detect_transient_fx(a, b, c, d, e) (forced_transient)
#endif
#include "../../c-code/lib_enc/hq_core_enc_fx.c"
#include "../../c-code/lib_enc/core_switching_enc_fx.c"

static void case_prepare(void)
{
    Encoder_State_fx *st = hq_new_state();
    static const int frames[] = {160, 320, 640, 960};
    int input_frame = frames[random_range(0, 3)];
    Word32 wtda_audio[2 * L_FRAME48k];
    Word16 audio[2 * L_FRAME48k];
    static const int rates[] = {7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000};
    Word16 num_bits = (Word16)random_range(200, 1600);
    st->last_L_frame_fx = (Word16)(random_range(0, 1) ? 256 : 320);
    st->core_brate_fx = rates[random_range(0, 8)];
    st->bwidth_fx = (Word16)random_range(0, 3);
    for (int i = 0; i < 2 * L_FRAME48k; i++) { audio[i] = (Word16)random_range(-9000, 9000); wtda_audio[i] = random_range(-100000, 100000); }
    for (int i = 0; i < L_FRAME32k; i++) st->old_out_fx[i] = (Word16)random_range(-50, 50);
    put1("input_frame", input_frame); put1("last_l_frame", st->last_L_frame_fx); put1("rate", st->core_brate_fx); put1("bwidth", st->bwidth_fx);
    put1("num_bits", num_bits); put16("audio", audio, 2 * input_frame); put32("wtda", wtda_audio, 2 * input_frame);
    /* the frame starts input_frame samples into the buffer, as in hq_core_enc_fx */
    core_switching_hq_prepare_enc_fx(st, &num_bits, (Word16)input_frame, wtda_audio, audio + input_frame);
    arrow();
    put1("out_num_bits", num_bits); put32("out_wtda", wtda_audio, 2 * input_frame); put16("out_old_out", st->old_out_fx, L_FRAME32k);
    end_line();
    free(st);
}

static void case_core(void)
{
    Encoder_State_fx *st = hq_new_state();
    static const int frames[] = {160, 320, 640};
    static const int rates[] = {7200, 8000, 9600, 13200};
    int input_frame = frames[random_range(0, 2)];
    int bwidth = random_range(0, 1) ? NB : WB;
    if (input_frame == 160) bwidth = NB;
    int rate = rates[random_range(0, 3)];
    int last_core = random_range(0, 2) == 0 ? ACELP_CORE : random_range(0, 1) ? HQ_CORE : AMR_WB_CORE;
    Word16 audio[L_FRAME48k];
    int transient = random_range(0, 3) == 0;
#ifdef FORCE_TRANSIENT
    forced_transient = (Word16)transient;
#endif
    st->core_brate_fx = rate; st->total_brate_fx = rate; st->bwidth_fx = (Word16)bwidth;
    st->last_core_fx = (Word16)last_core;
    st->last_L_frame_fx = (Word16)(random_range(0, 1) ? 256 : 320);
    st->old_input_signal_fx = st->input_buff;
    for (int i = 0; i < 2 * L_FRAME48k && i < 1965; i++) st->input_buff[i] = (Word16)random_range(-7000, 7000);
    for (int i = 0; i < input_frame; i++) audio[i] = (Word16)(random_range(0, 5) == 0 ? random_range(-12000, 12000) : random_range(-3000, 3000));
    st->tcx_cfg.tcx_curr_overlap_mode = (Word16)OVERLAP;
    st->nb_bits_tot_fx = (Word16)random_range(0, 6);
    for (int i = 0; i < 2; i++) st->last_bitalloc_max_band_fx[i] = (Word16)random_range(0, 1);
    for (int i = 0; i < 32; i++) { st->last_ni_gain_fx[i] = random_range(0, 300000); st->last_env_fx[i] = (Word16)random_range(0, 400); }
    for (int i = 0; i < L_FRAME32k; i++) st->old_out_fx[i] = (Word16)random_range(-50, 50);
    put1("input_frame", input_frame); put1("rate", rate); put1("bwidth", bwidth); put1("last_core", last_core);
    put1("last_l_frame", st->last_L_frame_fx); put1("curr_overlap", st->tcx_cfg.tcx_curr_overlap_mode); put1("nb_bits_tot", st->nb_bits_tot_fx);
    put1("transient", transient); put16("history", st->input_buff, input_frame); put16("audio", audio, input_frame);
    put16("last_bitalloc", st->last_bitalloc_max_band_fx, 2); put32("last_ni_gain", st->last_ni_gain_fx, 32); put16("last_env", st->last_env_fx, 32);
    hq_core_enc_fx(st, audio, (Word16)input_frame, LOW_RATE_HQ_CORE, 0);
    arrow();
    put1("out_nb_acelp", st->Nb_ACELP_frames_fx); put1("out_last_overlap", st->tcx_cfg.tcx_last_overlap_mode);
    put1("out_curr_overlap", st->tcx_cfg.tcx_curr_overlap_mode);
    put16("out_last_bitalloc", st->last_bitalloc_max_band_fx, 2); put32("out_last_ni_gain", st->last_ni_gain_fx, 32); put16("out_last_env", st->last_env_fx, 32);
    put16("out_old_out", st->old_out_fx, L_FRAME32k);
    put_indices(st);
    end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "prepare")) case_prepare();
        else if (!strcmp(argv[2], "core")) case_core();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
