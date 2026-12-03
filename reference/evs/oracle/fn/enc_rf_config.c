/* Function-level oracle for the channel-aware configuration functions of lib_enc/core_enc_ol.c:
 * BITS_ALLOC_ACELP_config_rf, BITS_ALLOC_TCX_config_rf and closest_centroid_rf, on synthetic
 * in-domain inputs (every coder type, both subframe counts, both FEC indicators, steady and moving
 * pitch tracks around every threshold, every core of the previous frame).
 *
 *   corpus bits_alloc_acelp COUNT SEED | bits_alloc_tcx | closest_centroid
 */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"
#include "options.h"

void closest_centroid_rf(const Word16 *data, const Word16 *weights, const Word16 *quantizer, const Word16 centroids, const Word16 length, Word16 *ind_vec);

static void case_bits_alloc_acelp(void)
{
    static const Word16 coder_types[] = {INACTIVE, UNVOICED, VOICED, GENERIC, TRANSITION, AUDIO};
    static const Word16 thresholds[] = {0, 16, 64, 80};
    Word16 tilt_code[5], pitch_buf[4];
    Word16 coder_type = coder_types[random_range(0, 5)];
    Word16 nb_subfr = random_range(0, 1) ? 4 : 5;
    Word16 indicator = (Word16)random_range(0, 1);
    Word16 frame_type = 0x5555, target_bits = 0x5555;
    int mode = random_range(0, 4);
    static const Word16 limits[] = {15729, 15401, 14746, 1638, 9830};
    /* the tilt of the code: mostly high or low (the decision thresholds are 0.05 .. 0.48) */
    for (int i = 0; i < 5; i++) {
        if (mode == 0) tilt_code[i] = (Word16)random_range(15000, 32767);
        else if (mode == 1) tilt_code[i] = (Word16)random_range(-2000, 3000);
        else if (mode == 2) tilt_code[i] = (Word16)random_range(0, 20000);
        else if (mode == 3) tilt_code[i] = (Word16)random_range(-32768, 32767);
        else tilt_code[i] = 0;
    }
    if (mode == 4) {
        /* the maximum, or all of them (the mean), right at a decision threshold */
        Word16 limit = limits[random_range(0, 4)], offset = (Word16)random_range(0, 1);
        if (random_range(0, 1)) {
            for (int i = 0; i < 5; i++) tilt_code[i] = (Word16)(limit - 5);
            tilt_code[random_range(0, 4)] = (Word16)(limit + offset);
        } else {
            for (int i = 0; i < 5; i++) tilt_code[i] = (Word16)(limit + offset);
        }
        if (random_range(0, 3)) coder_type = random_range(0, 1) ? VOICED : GENERIC;
    }
    /* a pitch track that moves by at most one of the thresholds, or not at all */
    Word16 step = thresholds[random_range(0, 3)] + (Word16)(random_range(0, 2) ? 0 : random_range(-1, 1));
    pitch_buf[0] = (Word16)random_range(2000, 9000);
    for (int i = 1; i < 4; i++) pitch_buf[i] = (Word16)(pitch_buf[i - 1] + (random_range(0, 3) == 0 ? random_range(-step, step) : random_range(0, 1) ? 0 : step));
    BITS_ALLOC_ACELP_config_rf(coder_type, tilt_code, &frame_type, &target_bits, nb_subfr, indicator, pitch_buf);
    put1("coder_type", coder_type); put16("tilt_code", tilt_code, 5); put1("nb_subfr", nb_subfr);
    put1("indicator", indicator); put16("pitch_buf", pitch_buf, 4);
    arrow();
    put1("frame_type", frame_type); put1("target_bits", target_bits);
    end_line();
}

static void case_bits_alloc_tcx(void)
{
    static const Word16 coder_types[] = {INACTIVE, UNVOICED, VOICED, GENERIC, TRANSITION, AUDIO};
    Word16 frame_type = 0x5555, target_bits = 0x5555;
    Word16 plc_mode = (Word16)random_range(0, 2);
    Word16 coder_type = coder_types[random_range(0, 5)];
    Word16 last_core = (Word16)random_range(-1, 3);
    Word16 td_mode = (Word16)random_range(0, 1);
    BITS_ALLOC_TCX_config_rf(&frame_type, &target_bits, plc_mode, coder_type, last_core, td_mode);
    put1("plc_mode", plc_mode); put1("coder_type", coder_type); put1("last_core", last_core); put1("td_mode", td_mode);
    arrow();
    put1("frame_type", frame_type); put1("target_bits", target_bits);
    end_line();
}

static void case_closest_centroid(void)
{
    Word16 data[16], weights[16], ind = 0x5555;
    int row = random_range(0, 255), mode = random_range(0, 2);
    /* a codebook vector plus noise, the first stage residual (Q6) of the encoder, or anything */
    for (int i = 0; i < 16; i++) {
        data[i] = (Word16)(lsf_q_diff_cb_8b_rf[row * 16 + i] + (mode == 0 ? random_range(-300, 300) : 0));
        if (mode == 1) data[i] = (Word16)random_range(-3000, 3000);
        if (mode == 2) data[i] = random16();
        weights[i] = (Word16)(random_range(0, 3) == 0 ? random_range(0, 32767) : random_range(0, 4000));
    }
    closest_centroid_rf(data, weights, lsf_q_diff_cb_8b_rf, 256, 16, &ind);
    put16("data", data, 16); put16("weights", weights, 16);
    arrow();
    put1("ind", ind);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    const char *function = argv[2];
    int count = atoi(argv[3]);
    seed_random(argv[4]);
    for (int i = 0; i < count; i++) {
        if (!strcmp(function, "bits_alloc_acelp")) case_bits_alloc_acelp();
        else if (!strcmp(function, "bits_alloc_tcx")) case_bits_alloc_tcx();
        else if (!strcmp(function, "closest_centroid")) case_closest_centroid();
        else { fprintf(stderr, "unknown function %s\n", function); return 2; }
    }
    return 0;
}
