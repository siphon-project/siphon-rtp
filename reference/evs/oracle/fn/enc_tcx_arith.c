/* Function-level oracle for the TCX arithmetic coder of the encoder: lib_enc/ari_enc.c,
 * lib_enc/ari_hm_enc.c, lib_enc/ACcontextMapping_enc.c.
 *
 *   fn_enc_tcx_arith corpus ari COUNT SEED        a random run of ari_encode_14bits_ext / _sign / _range,
 *                                                 ended by ari_done_encoding or ari_done_cbr_encoding
 *   fn_enc_tcx_arith corpus search COUNT SEED     SearchPeriodicityIndex (plain, LTP-guided, unfiltered)
 *   fn_enc_tcx_arith corpus encode_index COUNT SEED
 *   fn_enc_tcx_arith corpus hm_analyse COUNT SEED tcx_hm_analyse
 *   fn_enc_tcx_arith corpus ac COUNT SEED         ACcontextMapping_encode2_estimate_no_mem_s17_LC (plain
 *                                                 and mapped) then ACcontextMapping_encode2_no_mem_s17_LC
 */
#include "enc_hq_common.h"

static void put_bits_state(const TastatEnc *s)
{
    put1("low", s->low); put1("high", s->high); put1("vobf", s->vobf);
}

static void case_ari(void)
{
    static Word16 ptr[4096];
    TastatEnc s;
    int ops = random_range(1, 60), bits = random_range(80, 900), done = random_range(0, 2);
    long long kind[64], a[64], b[64];
    Word16 bp = 0;
    memset(ptr, 0, sizeof(ptr));
    ari_start_encoding_14bits(&s);
    for (int i = 0; i < ops; i++) {
        kind[i] = random_range(0, 2);
        if (kind[i] == 0) { a[i] = random_range(0, 63); b[i] = (next_random() & 1) ? random_range(0, 3) : random_range(0, 16); }
        else if (kind[i] == 1) { a[i] = random_range(0, 1); b[i] = 0; }
        else { int low = random_range(0, 16000); int high = random_range(low + 1, 16384); a[i] = low; b[i] = high; }
    }
    put1("ops", ops); put1("bits", bits); put1("done", done);
    put_ll("kind", kind, ops); put_ll("a", a, ops); put_ll("b", b, ops);
    for (int i = 0; i < ops; i++) {
        /* the coder stops at its budget: an interval left un-normalised there is out of domain */
        if (bp + s.vobf + 40 >= bits) break;
        if (kind[i] == 0) bp = ari_encode_14bits_ext(ptr, bp, &s, b[i], ari_pk_s17_LC_ext[a[i]]);
        else if (kind[i] == 1) bp = ari_encode_14bits_sign(ptr, bp, bits, &s, (Word16)a[i]);
        else bp = ari_encode_14bits_range(ptr, bp, bits, &s, (Word16)a[i], (Word16)b[i]);
    }
    put1("overflow", ari_encode_overflow(&s));
    if (done == 0) bp = ari_done_encoding_14bits(ptr, bp, &s);
    else if (done == 1) bp = ari_done_cbr_encoding_14bits(ptr, bp, bits > bp + 20 ? bits : bp + 20, &s);
    arrow(); put1("bp", bp); put16("ptr", ptr, bp); put_bits_state(&s); end_line();
}

/* A spectrum of the coder's usual shape: a few non-zero lines, now and then a large one. */
static void random_spectrum(Word32 *x, int n, int style)
{
    int comb = random_range(4, 40);
    for (int i = 0; i < n; i++) {
        Word32 v;
        if (style == 0) v = random_range(-3000, 3000) << random_range(0, 18);
        else if (style == 1) v = (i % comb < 3) ? (random_range(-100000, 100000) << random_range(4, 14)) : (random_range(-300, 300) << random_range(0, 10));
        else v = (random_range(0, 5) == 0) ? (random_range(-20000, 20000) << random_range(0, 12)) : 0;
        x[i] = v;
    }
    if (n > 1 && next_random() % 16 == 0) { for (int i = 0; i < n; i++) x[i] = 0; x[random_range(0, n - 1)] = 1 << 20; }
}

static void case_search(void)
{
    static const int lengths[] = {64, 96, 128, 160, 200, 256, 288, 320, 360, 400, 512};
    Word32 mdct[800], unfiltered[800];
    int n = lengths[next_random() % (sizeof(lengths) / sizeof(lengths[0]))];
    int mode = random_range(0, 2); /* 0: plain, 1: LTP-guided, 2: unfiltered */
    Word16 target = (Word16)random_range(60, 500), lag = -1, gain = -1, rel = -1;
    random_spectrum(mdct, n, random_range(0, 2));
    if (mode == 2) { for (int i = 0; i < n; i++) { mdct[i] = L_abs(mdct[i]); unfiltered[i] = L_abs(mdct[i]) + (Word32)random_range(0, 5000); } }
    if (mode == 1) { lag = (Word16)random_range(250, 2300); gain = (Word16)random_range(0x3AE1 - 500, 32767); }
    else if (next_random() % 4 == 0) { lag = (Word16)random_range(250, 2300); gain = (Word16)random_range(0, 0x3AE1); }
    put1("n", n); put1("mode", mode); put1("target", target); put1("lag", lag); put1("gain", gain);
    put32("mdct", mdct, n); if (mode == 2) put32("unfiltered", unfiltered, n);
    Word16 index = SearchPeriodicityIndex(mdct, mode == 2 ? unfiltered : NULL, (Word16)n, target, lag, gain, &rel);
    arrow(); put1("index", index); put1("rel", rel); end_line();
}

static void case_encode_index(void)
{
    Encoder_State_fx *st = hq_new_state();
    Word16 bandwidth = (Word16)random_range(0, 1), index;
    if (next_random() & 1) { index = (Word16)random_range(0, 255); }
    else {
        Word16 ltp = (Word16)random_range(0, 16);
        int bits = NumRatioBits[bandwidth][ltp];
        index = (Word16)((ltp << 9) | kLtpHmFlag | random_range(1, 1 << bits));
    }
    put1("bandwidth", bandwidth); put1("index", index);
    Word16 bits = EncodeIndex(bandwidth, index, st);
    arrow(); put1("bits", bits); put_indices(st); end_line();
    free(st);
}

static void case_hm_analyse(void)
{
    static const int lengths[] = {64, 128, 200, 256, 288, 320, 400, 512};
    Word32 abs_spectrum[800], env[800], env_out[800];
    Word16 prm_hm[3] = {7, 7, 7}, bits = -1, e = 0;
    int n = lengths[next_random() % (sizeof(lengths) / sizeof(lengths[0]))];
    Word16 coder_type = (Word16)random_range(0, 3), target = (Word16)random_range(60, 500);
    Word16 lag = -1, gain = 0;
    if (coder_type == 1) coder_type = (Word16)(next_random() & 1 ? 2 : 3);
    random_spectrum(abs_spectrum, n, random_range(0, 2));
    for (int i = 0; i < n; i++) { abs_spectrum[i] = L_abs(abs_spectrum[i]); env[i] = (Word32)random_range(4000, 1 << 18) << random_range(0, 3); }
    if (next_random() & 1) { lag = (Word16)random_range(250, 2300); gain = (Word16)random_range(0x3AE1 - 500, 32767); }
    memcpy(env_out, env, sizeof(env));
    put1("n", n); put1("coder_type", coder_type); put1("target", target); put1("lag", lag); put1("gain", gain);
    put32("abs_spectrum", abs_spectrum, n); put32("env", env, n);
    tcx_hm_analyse(abs_spectrum, &e, (Word16)n, env_out, target, coder_type, prm_hm, lag, gain, &bits);
    arrow(); put1("bits", bits); put16("prm_hm", prm_hm, 3); put32("env_out", env_out, n); end_line();
}

static void put_hm_state(const CONTEXT_HM_CONFIG *hm, int n)
{
    put1("hm_peaks", hm->numPeakIndices); put1("hm_holes", hm->numHoleIndices);
    put16("hm_index", hm->indexBuffer, n + 1);
}

static void case_ac(void)
{
    static const int lengths[] = {64, 128, 200, 256, 288, 320, 400, 512, 640};
    Word16 x[1200], xs[1200], index_buffer[1200 + 2];
    CONTEXT_HM_CONFIG hm, *hmp = NULL;
    Encoder_State_fx *st = hq_new_state();
    int n = lengths[next_random() % (sizeof(lengths) / sizeof(lengths[0]))];
    int mapped = next_random() & 1, density = random_range(2, 30), big = random_range(0, 3);
    Word16 target = (Word16)random_range(80, 1100), stop_in = (Word16)(next_random() & 1);
    Word16 period = (Word16)random_range(0, 255), res_bits = (Word16)random_range(0, 40);
    memset(x, 0, sizeof(x)); memset(index_buffer, 0, sizeof(index_buffer));
    for (int i = 0; i < n; i++) {
        if (random_range(0, density) == 0) {
            int mag = big == 0 ? 1 : random_range(1, big == 1 ? 3 : big == 2 ? 9 : 300);
            x[i] = (Word16)((next_random() & 1) ? mag : -mag);
        }
    }
    if (next_random() % 8 == 0) memset(x, 0, sizeof(Word16) * n);
    for (int i = 0; i < 64; i++) x[n + i] = (Word16)(next_random() & 1);
    hm.indexBuffer = index_buffer;
    if (mapped) { ConfigureContextHm((Word16)n, target, period, -1, &hm); hmp = &hm; }
    memcpy(xs, x, sizeof(x));
    put1("n", n); put1("mapped", mapped); put1("target", target); put1("stop_in", stop_in); put1("period", period);
    put1("res_bits", res_bits); put16("x", x, n + 64);
    Word16 lastnz = -1, n_encoded = -1, stop = stop_in;
    Word16 bits = ACcontextMapping_encode2_estimate_no_mem_s17_LC(x, (Word16)n, &lastnz, &n_encoded, target, &stop, hmp);
    arrow(); put1("est_bits", bits); put1("lastnz", lastnz); put1("n_encoded", n_encoded); put1("stop", stop);
    if (mapped) put_hm_state(&hm, n);
    /* the quantized spectrum the encoder passes on: truncated at what fits when it stopped */
    if (stop != 0) memset(x + n_encoded, 0, sizeof(Word16) * (n - n_encoded));
    Word16 coded = ACcontextMapping_encode2_no_mem_s17_LC(st, x, (Word16)n, lastnz, target, res_bits, hmp);
    put1("coded", coded); put16("x_after", x, n + 64); put_indices(st);
    if (mapped) { put1("hm_peaks_after", hm.numPeakIndices); put16("hm_index_after", hm.indexBuffer, n + 1); }
    end_line();
    free(st);
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "ari")) case_ari();
        else if (!strcmp(argv[2], "search")) case_search();
        else if (!strcmp(argv[2], "encode_index")) case_encode_index();
        else if (!strcmp(argv[2], "hm_analyse")) case_hm_analyse();
        else if (!strcmp(argv[2], "ac")) case_ac();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
