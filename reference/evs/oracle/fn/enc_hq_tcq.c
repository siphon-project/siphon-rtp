/* Function-level oracle for the encoder half of lib_com/tcq_position_arith_fx.c and
 * lib_enc/tcq_core_enc_fx.c.
 *
 *   corpus arith COUNT SEED     ar_make_model + ar_encode_fx + ar_encode_uniform_fx + ar_encoder_done_fx
 *   corpus band COUNT SEED      GetISCScale_fx (with TCQnew_fx), then the position, magnitude and sign
 *                               coding of the band and the flush; the coded bytes
 *   corpus lsb COUNT SEED       TCQLSB_fx, SaveTCQdata_fx and RestoreTCQ_fx on random LSB buffers
 *   corpus tcq_core COUNT SEED  tcq_core_LR_enc_fx on a frame layout from hq2_core_configure_fx
 */
#include "enc_hq_common.h"
#include "../../c-code/lib_com/tcq_position_arith_fx.c"
#include "../../c-code/lib_enc/tcq_core_enc_fx.c"

static void put_bytes(const char *name, const UWord8 *x, int n)
{
    printf(" %s=", name);
    for (int i = 0; i < n; i++) printf(i ? ",%u" : "%u", x[i]);
}

static void bs_start(BITSTREAM_FX *bs)
{
    memset(bs, 0, sizeof(*bs));
    bs->curPos = 7;
}

static void case_arith(void)
{
    BITSTREAM_FX bs;
    ARCODEC_FX ar;
    Word16 freq[24], model[26];
    long long symbols[16], uniform[8], widths[8];
    int len = random_range(2, 20), n = random_range(1, 16), u = random_range(0, 8);
    for (int i = 0; i < len; i++) freq[i] = (Word16)(next_random() & 1 ? random_range(1, 40) : random_range(1, 2000));
    memset(model, 0, sizeof(model));
    int made = ar_make_model_fx(freq, model, (Word16)len);
    for (int i = 0; i < n; i++) symbols[i] = random_range(0, len - 1);
    for (int i = 0; i < u; i++) { widths[i] = random_range(1, 12); uniform[i] = next_random() & ((1u << widths[i]) - 1); }
    put1("len", len); put16("freq", freq, len); put_ll("symbols", symbols, n); put_ll("uniform", uniform, u); put_ll("widths", widths, u);
    bs_start(&bs);
    memset(&ar, 0, sizeof(ar));
    ar.bsInst = &bs;
    ar_encoder_start_fx(&ar, &bs, 2000);
    for (int i = 0; i < n; i++) ar_encode_fx(&ar, model, symbols[i]);
    for (int i = 0; i < u; i++) ar_encode_uniform_fx(&ar, (UWord32)uniform[i], widths[i]);
    ar_encoder_done_fx(&ar);
    arrow();
    put1("made", made); put16("model", model, len + 1);
    put_bytes("bytes", bs.buf, bs.numByte + 1);
    put1("num_bits", ar.num_bits); put1("numbits", bs.numbits); put1("bits_to_follow", ar.bits_to_follow);
    put1("low", ar.low); put1("high", ar.high);
    end_line();
}

static void random_quants(Word32 *q, int size)
{
    int style = random_range(0, 3);
    for (int i = 0; i < size; i++) {
        if (style == 0) q[i] = random_range(-20000, 20000);
        else if (style == 1) q[i] = random_range(0, 4) == 0 ? random_range(-60000, 60000) : random_range(-2000, 2000);
        else if (style == 2) q[i] = i == size / 3 ? 50000 : random_range(-300, 300);
        else q[i] = random_range(0, 2) ? 0 : random_range(-9000, 9000);
    }
}

static void case_band(void)
{
    BITSTREAM_FX bs;
    ARCODEC_FX ar;
    Word32 quants[TCQ_MAX_BAND_SIZE], savedstates[TCQ_MAX_BAND_SIZE], qscale = 0, surplus, abuffer[MAX_PULSES], sbuffer[MAX_PULSES];
    Word16 magn[TCQ_MAX_BAND_SIZE], mbuffer[MAX_PULSES], pulses = 0, nzp = 0, bcount = 0;
    Word32 est = 0;
    int size = random_range(2, 48);
    Word32 bits = random_range(0, 6) == 0 ? -random_range(0, 300000) : random_range(1, 90) * 65536 + random_range(0, 65535);
    int no_tcq = random_range(0, 2) == 0;
    int with_lsb = random_range(0, 1);
    random_quants(quants, size);
    surplus = random_range(-3, 3) * 65536 + random_range(0, 65535);
    memset(magn, 0, sizeof(magn)); memset(savedstates, 0, sizeof(savedstates));
    memset(abuffer, 0, sizeof(abuffer)); memset(sbuffer, 0, sizeof(sbuffer)); memset(mbuffer, 0, sizeof(mbuffer));
    put1("size", size); put1("bits", bits); put1("no_tcq", no_tcq); put1("with_lsb", with_lsb); put1("surplus", surplus);
    put32("quants", quants, size);
    Word32 ret = GetISCScale_fx(quants, (Word16)size, bits, magn, &qscale, &surplus, &pulses, savedstates, no_tcq, &nzp,
                                with_lsb ? &bcount : NULL, abuffer, mbuffer, sbuffer);
    bs_start(&bs);
    memset(&ar, 0, sizeof(ar));
    ar_encoder_start_fx(&ar, &bs, 4000);
    Word32 e1 = encode_position_ari_fx(&ar, magn, (Word16)size, &est);
    Word32 e2 = no_tcq ? encode_magnitude_usq_fx(&ar, magn, (Word16)size, pulses, nzp, &est)
                       : encode_magnitude_tcq_fx(&ar, magn, (Word16)size, pulses, nzp, savedstates, &est);
    Word32 e3 = encode_signs_fx(&ar, magn, (Word16)size, nzp, &est);
    ar_encoder_done_fx(&ar);
    arrow();
    put1("ret", ret); put16("magn", magn, size); put1("qscale", qscale); put1("out_surplus", surplus);
    put1("pulses", pulses); put1("nzp", nzp); put32("savedstates", savedstates, size);
    put1("bcount", bcount);
    put32("abuffer", abuffer, bcount); put16("mbuffer", mbuffer, bcount); put32("sbuffer", sbuffer, bcount);
    put1("e1", e1); put1("e2", e2); put1("e3", e3); put1("est", est);
    put_bytes("bytes", bs.buf, bs.numByte + 1); put1("num_bits", ar.num_bits);
    end_line();
}

static void case_lsb(void)
{
    BITSTREAM_FX bs;
    ARCODEC_FX ar;
    Word32 abuffer[MAX_PULSES], sbuffer[MAX_PULSES];
    Word16 mbuffer[MAX_PULSES], dpath[280], magn[64], restore_buf[MAX_PULSES];
    int bcount = random_range(0, 2 * TCQ_AMP);
    int size = random_range(2, 32), restore_count = random_range(0, 24);
    int flag_big = random_range(0, 1);
    memset(abuffer, 0, sizeof(abuffer)); memset(sbuffer, 0, sizeof(sbuffer)); memset(mbuffer, 0, sizeof(mbuffer));
    memset(dpath, 0, sizeof(dpath));
    for (int i = 0; i < bcount; i++) {
        abuffer[i] = random_range(-30000, 30000);
        mbuffer[i] = (Word16)(random_range(1, 6) * (random_range(0, 1) ? 1 : -1));
        sbuffer[i] = random_range(500, 40000);
    }
    for (int i = 0; i < size; i++) magn[i] = (Word16)(random_range(0, 2) ? 0 : random_range(-9, 9) * (flag_big ? 5 : 1));
    for (int i = 0; i < MAX_PULSES; i++) restore_buf[i] = (Word16)random_range(-40, 40);
    put1("bcount", bcount); put32("abuffer", abuffer, bcount); put16("mbuffer", mbuffer, bcount); put32("sbuffer", sbuffer, bcount);
    put1("size", size); put16("magn", magn, size); put1("restore_count", restore_count); put16("restore_buf", restore_buf, 24);
    TCQLSB_fx((Word16)bcount, abuffer, mbuffer, sbuffer, dpath);
    bs_start(&bs);
    memset(&ar, 0, sizeof(ar));
    ar_encoder_start_fx(&ar, &bs, 4000);
    SaveTCQdata_fx(&ar, dpath, TCQ_AMP);
    ar_encoder_done_fx(&ar);
    Word16 rc = (Word16)restore_count;
    RestoreTCQ_fx(magn, (Word16)size, &rc, restore_buf);
    arrow();
    put16("dpath", dpath, TCQ_AMP + 1); put16("out_mbuffer", mbuffer, bcount);
    put_bytes("bytes", bs.buf, bs.numByte + 1);
    put16("out_magn", magn, size); put1("out_restore_count", rc);
    end_line();
}

static void case_tcq_core(void)
{
    Encoder_State_fx *st = hq_new_state();
    static const int frames[] = {160, 320, 640};
    int input_frame = frames[random_range(0, 2)];
    int is_transient = random_range(0, 3) == 0, adjust = random_range(0, 4) == 0;
    Word16 bands, length, band_width[BANDS_MAX], band_start[BANDS_MAX], band_end[BANDS_MAX], eref, baw, gqlevs, Ngq, p2a_bands, p2a_th, pd_thresh, ld_slope, ni_coef;
    Word32 L_qint, R[BANDS_MAX], coefs_norm[L_FRAME48k], coefs_quant[L_FRAME48k];
    Word16 inp_vector[L_FRAME48k], npulses[BANDS_MAX], k_sort[BANDS_MAX], p2a_flags[BANDS_MAX], last_bitalloc[2];
    int num_bits = random_range(120, 420) * (input_frame / 160);
    /* the low rate core's own configurations: at most BANDS_MAX bands */
    do {
        hq2_core_configure_fx((Word16)input_frame, (Word16)num_bits, (Word16)is_transient, &bands, &length, band_width, band_start, band_end,
                              &L_qint, &eref, &baw, &gqlevs, &Ngq, &p2a_bands, &p2a_th, &pd_thresh, &ld_slope, &ni_coef, 0);
        num_bits = num_bits * 2 / 3;
    } while (bands > BANDS_MAX);
    memset(coefs_norm, 0, sizeof(coefs_norm)); memset(coefs_quant, 0, sizeof(coefs_quant)); memset(inp_vector, 0, sizeof(inp_vector));
    long budget = 0;
    for (int b = 0; b < bands; b++) {
        int style = random_range(0, 3);
        R[b] = random_range(0, 5) == 0 ? 0 : (Word32)band_width[b] * (Word32)random_range(1, 5) * 16384 + random_range(0, 65535);
        budget += (R[b] + 65535) >> 16;
        for (int i = band_start[b]; i <= band_end[b]; i++) {
            if (style == 0) coefs_norm[i] = random_range(-6000, 6000);
            else if (style == 1) coefs_norm[i] = random_range(0, 5) == 0 ? random_range(-25000, 25000) : random_range(-500, 500);
            else if (style == 2) coefs_norm[i] = i == band_start[b] + 2 ? 30000 : random_range(-100, 100);
            else coefs_norm[i] = random_range(0, 2) ? 0 : random_range(-4000, 4000);
        }
        p2a_flags[b] = (Word16)random_range(0, 1);
    }
    last_bitalloc[0] = (Word16)random_range(0, 1); last_bitalloc[1] = (Word16)random_range(0, 1);
    memset(npulses, 0, sizeof(npulses)); memset(k_sort, 0, sizeof(k_sort));
    Word16 bit_budget = (Word16)(budget + random_range(2, 30));
    int last = band_end[bands - 1] + 1;
    put1("input_frame", input_frame); put1("is_transient", is_transient); put1("adjust", adjust); put1("bit_budget", bit_budget);
    put1("bands", bands); put16("sfm_start", band_start, bands); put16("sfm_end", band_end, bands); put16("sfmsize", band_width, bands);
    put32("r", R, bands); put32("coefs_norm", coefs_norm, last); put16("p2a_flags", p2a_flags, bands); put1("p2a_bands", p2a_bands);
    put16("last_bitalloc", last_bitalloc, 2);
    tcq_core_LR_enc_fx(st, inp_vector, coefs_norm, coefs_quant, bit_budget, bands, band_start, band_end, band_width, R, npulses, k_sort,
                       p2a_flags, p2a_bands, last_bitalloc, (Word16)input_frame, (Word16)adjust, (Word16)is_transient);
    arrow();
    put16("inp_vector", inp_vector, last); put32("coefs_quant", coefs_quant, last); put32("out_r", R, bands);
    put16("npulses", npulses, bands); put16("k_sort", k_sort, bands);
    put_indices(st);
    end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "arith")) case_arith();
        else if (!strcmp(argv[2], "band")) case_band();
        else if (!strcmp(argv[2], "lsb")) case_lsb();
        else if (!strcmp(argv[2], "tcq_core")) case_tcq_core();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
