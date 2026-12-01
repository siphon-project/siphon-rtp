/* Whole-state oracle for lib_enc/core_enc_init.c (init_coder_ace_plus, with init_tcx, init_sig_buffers,
 * init_acelp, init_modes and core_coder_reconfig under it) in the situation core_enc_switch.c calls
 * it: an encoder that has run, switching to another bit rate, bandwidth or codec mode.
 *
 *   fn_enc_core_init run SEED <EVS_cod arguments>
 *
 * The state is the one init_encoder_fx leaves for the command line (built with the reference's own
 * io_ini_enc_fx), then marked as running (ini_frame_fx = 1, last_* from the old configuration),
 * the signal buffers and memories filled with a random walk and the weighted-speech scalings
 * randomised, and a new configuration for the same input sampling rate chosen from SEED. One line:
 * the shift argument, the state before the call (`in.`), an arrow, the state after (`st.`). */
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

long frame = 0;

static const Word32 rates[] = {7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000};

static void random_walk16(Word16 *x, int n, int magnitude) { random_signal(x, n, magnitude); }

static void configure(Encoder_State_fx *st)
{
    Word32 rate = rates[next_random() % (sizeof(rates) / sizeof(rates[0]))];
    Word16 bwidth, top;
    switch (st->input_Fs_fx) { case 8000: top = NB; break; case 16000: top = WB; break; case 32000: top = SWB; break; default: top = FB; }
    if (st->input_Fs_fx == 8000 && rate > 24400) rate = 24400;
    if (rate <= 8000 && top > WB) top = WB;
    bwidth = (Word16)random_range(rate >= 32000 && top > NB ? WB : NB, top);
    st->Opt_AMR_WB_fx = 0;
    st->total_brate_fx = rate;
    st->bwidth_fx = bwidth;
    st->max_bwidth_fx = bwidth;
    st->Opt_RF_ON = 0;
    st->rf_fec_offset = 0;
    switch (rate) {
    case 7200: case 8000: case 13200: case 32000: case 64000: st->codec_mode = MODE1; break;
    default: st->codec_mode = MODE2;
    }
    if (rate == 13200 && (bwidth == WB || bwidth == SWB) && st->input_Fs_fx != 8000 && (next_random() & 1)) {
        st->Opt_RF_ON = 1;
        st->rf_fec_offset = 3;
        st->codec_mode = MODE2;
    }
}

int main(int argc, char **argv)
{
    if (argc < 7 || strcmp(argv[1], "run")) { fprintf(stderr, "usage: run SEED EVS_cod-arguments\n"); return 2; }
    seed_random(argv[2]);
    argv[2] = argv[0];
    char **io_argv = argv + 2;
    int io_argc = argc - 2;

    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    static Indice_fx ind_list[MAX_NUM_INDICES];
    FILE *f_input, *f_stream, *f_rate = NULL, *f_bwidth = NULL, *f_rf = NULL;
    Word16 quiet, no_delay_comp;

    fflush(stdout);
    int saved = dup(1);
    int null = open("/dev/null", O_WRONLY);
    dup2(null, 1);
    io_ini_enc_fx(io_argc, io_argv, &f_input, &f_stream, &f_rate, &f_bwidth, &f_rf, &quiet, &no_delay_comp, st);
    st->input_frame_fx = extract_l(Mult_32_16(st->input_Fs_fx, 0x0290));
    st->ind_list_fx = ind_list;
    init_encoder_fx(st);

    /* a running encoder: first frame done */
    st->ini_frame_fx = 1;
    st->last_L_frame_fx = st->L_frame_fx;
    st->last_total_brate_fx = st->total_brate_fx;
    st->last_bwidth_fx = st->bwidth_fx;
    st->last_codec_mode = st->codec_mode;
    if (st->Opt_AMR_WB_fx) st->last_core_fx = AMR_WB_CORE;
    else if (st->codec_mode == MODE1) st->last_core_fx = (next_random() & 1) ? ACELP_CORE : HQ_CORE;
    else st->last_core_fx = (Word16)random_range(ACELP_CORE, TCX_10_CORE);

    /* signals and memories the switch resamples or reads */
    random_walk16(st->buf_speech_enc, (int)(sizeof(st->buf_speech_enc) / 2), 8000);
    random_walk16(st->buf_speech_enc_pe, (int)(sizeof(st->buf_speech_enc_pe) / 2), 8000);
    random_walk16(st->buf_speech_ltp, (int)(sizeof(st->buf_speech_ltp) / 2), 8000);
    random_walk16(st->buf_wspeech_enc, (int)(sizeof(st->buf_wspeech_enc) / 2), 8000);
    random_walk16(st->old_wsp_fx, (int)(sizeof(st->old_wsp_fx) / 2), 8000);
    random_walk16(st->old_inp_12k8_fx, (int)(sizeof(st->old_inp_12k8_fx) / 2), 8000);
    random_walk16(st->old_inp_16k_fx, (int)(sizeof(st->old_inp_16k_fx) / 2), 8000);
    random_walk16(st->LPDmem.old_exc, (int)(sizeof(st->LPDmem.old_exc) / 2), 8000);
    random_walk16(st->LPDmem.mem_syn_r, (int)(sizeof(st->LPDmem.mem_syn_r) / 2), 8000);
    random_walk16(st->LPDmem.mem_syn, (int)(sizeof(st->LPDmem.mem_syn) / 2), 8000);
    random_walk16(st->LPDmem.mem_syn2, (int)(sizeof(st->LPDmem.mem_syn2) / 2), 8000);
    random_walk16(st->LPDmem.Txnq, (int)(sizeof(st->LPDmem.Txnq) / 2), 8000);
    random_walk16(st->LPDmem.syn, (int)(sizeof(st->LPDmem.syn) / 2), 8000);
    random_walk16(st->mem_syn1_fx, (int)(sizeof(st->mem_syn1_fx) / 2), 8000);
    st->prev_Q_new = (Word16)random_range(-2, 3);
    st->prev_Q_old = (Word16)random_range(-2, 3);
    st->tcxltp_pitch_int_past = (Word16)random_range(0, st->L_frame_fx);
    st->tcxltp_pitch_fr_past = (Word16)random_range(-3, 3);
    st->tec_tfa = (Word16)(next_random() & 1);
    st->mem_bpf.lp_error = (Word32)next_random();
    st->nb_bits_tot_fx = 0;

    configure(st);
    st->igf = st->codec_mode == MODE2 ? getIgfPresent(st->total_brate_fx, st->bwidth_fx, st->Opt_RF_ON) : 0;
    st->rf_mode = st->Opt_RF_ON;
    Word16 shift = (Word16)random_range(-2, 3);

    fflush(stdout);
    dup2(saved, 1);
    rd_record_cldfb(st);
    put1("shift", shift);
    rd_dump_EncoderState(" in.", st);
    fflush(stdout);
    dup2(null, 1);
    init_coder_ace_plus(st, shift);
    fflush(stdout);
    dup2(saved, 1);
    arrow();
    rd_dump_EncoderState(" st.", st);
    end_line();
    return 0;
}
