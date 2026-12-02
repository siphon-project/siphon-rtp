/* Function-level oracle for the encoder's TCX20 switching helpers of the coordinator:
 *   lib_enc/pitch_ol.c      pitchDoubling_det
 *
 *   fn_enc_e3_switching corpus FUNCTION COUNT SEED
 *
 * Inputs are what core_acelp_tcx20_switching feeds it in a narrow-band frame: two open-loop pitch
 * values of the 12.8 kHz core, the fractional pitch and voicing of the four subframes and the
 * weighted speech (a periodic signal plus noise at the working scaling), with its memory in front.
 */
#include "harness.h"
#include "prot_fx.h"
#include "cnst_fx.h"
#include "rom_enc_fx.h"
#include "../../c-code/lib_enc/pitch_ol.c"

#define HISTORY 512
#define LENGTH  (HISTORY + 2 * L_FRAME + 64)

static void case_pitch_doubling_det(void)
{
    Word16 buffer[LENGTH];
    Word16 pitch_ol[2], t_op_fr[4], voicing_fr[4];
    Word16 in_pitch[2], in_fr[4], in_voicing[4];
    int period = random_range(40, 140);
    int amplitude = random_range(500, 9000);
    for (int i = 0; i < LENGTH; i++) {
        int phase = (i % period) * 2 - period;
        buffer[i] = (Word16)(phase * amplitude / period + random_range(-amplitude / 8, amplitude / 8));
        if (random_range(0, 9) == 0) buffer[i] = (Word16)random_range(-amplitude, amplitude);
    }
    int doubled = random_range(0, 2);
    pitch_ol[0] = (Word16)(doubled ? 2 * period : random_range(PIT_MIN_SHORTER, 2 * L_SUBFR + 40));
    pitch_ol[1] = (Word16)(doubled == 2 ? 3 * period : random_range(PIT_MIN_SHORTER, 2 * L_SUBFR + 40));
    if (pitch_ol[0] > 231) pitch_ol[0] = 231;
    if (pitch_ol[1] > 231) pitch_ol[1] = 231;
    for (int i = 0; i < 4; i++) {
        t_op_fr[i] = (Word16)random_range(PIT_MIN_SHORTER * 4, 231 * 4);
        voicing_fr[i] = (Word16)random_range(0, 32767);
        if (random_range(0, 3) == 0) voicing_fr[i] = (Word16)random_range(0, 3000);
    }
    memcpy(in_pitch, pitch_ol, sizeof(in_pitch));
    memcpy(in_fr, t_op_fr, sizeof(in_fr));
    memcpy(in_voicing, voicing_fr, sizeof(in_voicing));

    put16("wsp", buffer, LENGTH); put16("pitch_ol", pitch_ol, 2); put16("t_op_fr", t_op_fr, 4);
    put16("voicing_fr", voicing_fr, 4);
    pitchDoubling_det(buffer + HISTORY, pitch_ol, t_op_fr, voicing_fr);
    arrow();
    put16("out_pitch_ol", pitch_ol, 2); put16("out_t_op_fr", t_op_fr, 4); put16("out_voicing_fr", voicing_fr, 4);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "pitchDoubling_det")) case_pitch_doubling_det();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
