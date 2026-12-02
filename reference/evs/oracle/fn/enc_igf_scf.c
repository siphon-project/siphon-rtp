/* Function-level oracle for lib_enc/igf_scf_enc.c (IGFSCFEncoderOpen / Encode / Reset /
 * SaveContextState / RestoreContextState and the static quant_ctx, arith_encode_bits,
 * arith_encode_residual, encode_sfe_vector under Encode) and lib_enc/ari_enc.c.
 *
 *   fn_enc_igf_scf corpus FUNCTION COUNT SEED     FUNCTION is scf_sequence or ari_sequence
 *
 * scf_sequence: a coder opened for one of the bit-rate / bandwidth combinations the encoder runs IGF
 * at, then a sequence of operations on it, each printed with the coder state after it:
 *   op 0  encode with real encoding (bits go to the list of indices)
 *   op 1  save the context, encode counting bits only, restore it (what IGF_WriteEnvelope does with
 *         no list of indices)
 *   op 2  reset
 * The SCF vectors are in the range IGF_CalculateEnvelope produces (0..91): random walks of several
 * step sizes, constants, and jumps big enough to reach the escape codes of arith_encode_residual
 * (the tails: extra < 15, extra >= 15, extra_tmp >= 63).
 *
 * ari_sequence: a sequence of the arithmetic coder's own operations on an expanded bit buffer. */
#include "enc_state_dump.h"

typedef struct { Word32 rate; Word16 mode, rf; } Combo;

/* what getIgfPresent allows, per bandwidth mode (WB 1, SWB 2, FB 3) */
static const Combo combos[] = {
    {9600, 1, 0}, {13200, 1, 1},
    {9600, 2, 0}, {13200, 2, 0}, {13200, 2, 1}, {16400, 2, 0}, {24400, 2, 0}, {32000, 2, 0}, {48000, 2, 0},
    {16400, 3, 0}, {24400, 3, 0}, {32000, 3, 0}, {48000, 3, 0}, {96000, 3, 0}, {128000, 3, 0},
};
#define NCOMBOS (int)(sizeof(combos) / sizeof(combos[0]))
#define MAX_OPS 8

static Indice_fx ind_list[MAX_NUM_INDICES];

static void put_state(const char *pre, IGFSCFENC_INSTANCE *h)
{
    rd_put_i16(pre, "ptrBitIndex", &h->ptrBitIndex, 1);
    rd_put_i16(pre, "bitCount", &h->bitCount, 1);
    rd_put_i16(pre, "prev", h->prev, 64);
    rd_put_i16(pre, "prevSave", h->prevSave, 64);
    rd_put_i16(pre, "scfCountLongBlock", &h->scfCountLongBlock, 1);
    rd_put_i16(pre, "t", &h->t, 1);
    rd_put_i16(pre, "tSave", &h->tSave, 1);
    rd_put_i32(pre, "low", &h->acState.low, 1);
    rd_put_i32(pre, "high", &h->acState.high, 1);
    rd_put_i16(pre, "vobf", &h->acState.vobf, 1);
}

static void random_vector(Word16 *x, int n)
{
    int style = (int)(next_random() % 6);
    int value = random_range(0, 91);
    for (int i = 0; i < n; i++) {
        switch (style) {
        case 0: break;                                                     /* constant */
        case 1: value += random_range(-2, 2); break;                       /* smooth */
        case 2: value += random_range(-12, 12); break;                     /* around the table edge */
        case 3: value += random_range(-40, 40); break;                     /* the escape tails */
        case 4: value = random_range(0, 91); break;                        /* anything */
        default: value = next_random() % 3 ? 0 : random_range(0, 91);      /* mostly zero */
        }
        if (value < 0) value = 0;
        if (value > 91) value = 91;
        x[i] = (Word16)value;
    }
}

static void case_scf_sequence(void)
{
    const Combo *combo = &combos[next_random() % NCOMBOS];
    IGF_INFO info;
    IGFCommonFuncsIGFConfiguration(combo->rate, combo->mode, &info, combo->rf);
    Word16 count = (Word16)(info.grid[0].stopSfb - info.grid[0].startSfb);
    IGFSCFENC_INSTANCE h;
    memset(&h, 0, sizeof h);
    IGFSCFEncoderOpen(&h, count, combo->rate, combo->mode, combo->rf);

    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    st->ind_list_fx = ind_list;
    for (int i = 0; i < MAX_NUM_INDICES; i++) ind_list[i].nb_bits = -1;
    st->last_ind_fx = -1;

    int ops = (int)random_range(1, MAX_OPS);
    put1("rate", combo->rate); put1("mode", combo->mode); put1("rf", combo->rf);
    put1("count", count); put1("ops", ops);
    Word16 kinds[MAX_OPS], indep[MAX_OPS], bit_counts[MAX_OPS], vectors[MAX_OPS][64];
    for (int k = 0; k < ops; k++) {
        kinds[k] = (Word16)(next_random() % 8 == 0 ? 2 : (next_random() & 1));
        indep[k] = (Word16)(k == 0 || next_random() % 4 == 0);
        bit_counts[k] = (Word16)random_range(0, 300);
        random_vector(vectors[k], 64);
    }
    put16("kinds", kinds, ops); put16("indep", indep, ops); put16("bit_counts", bit_counts, ops);
    for (int k = 0; k < ops; k++) { char name[16]; snprintf(name, sizeof name, "vector%d", k); put16(name, vectors[k], 64); }
    arrow();
    for (int k = 0; k < ops; k++) {
        char pre[16];
        snprintf(pre, sizeof pre, "op%d.", k);
        Word16 result = 0, first = st->next_ind_fx;
        if (kinds[k] == 0) result = IGFSCFEncoderEncode(&h, st, bit_counts[k], vectors[k], indep[k], 1);
        else if (kinds[k] == 1) {
            IGFSCFEncoderSaveContextState(&h);
            result = IGFSCFEncoderEncode(&h, NULL, bit_counts[k], vectors[k], indep[k], 0);
            IGFSCFEncoderRestoreContextState(&h);
        } else IGFSCFEncoderReset(&h);
        rd_put1(pre, "result", result);
        Word16 value[BITBUFSIZE], bits[BITBUFSIZE];
        int n = st->next_ind_fx - first;
        for (int i = 0; i < n; i++) { value[i] = (Word16)ind_list[first + i].value; bits[i] = ind_list[first + i].nb_bits; }
        rd_put1(pre, "written", n);
        rd_put_i16(pre, "written_value", value, n);
        rd_put_i16(pre, "written_bits", bits, n);
        put_state(pre, &h);
    }
    end_line();
    free(st);
}

static void case_ari_sequence(void)
{
    static Word16 ptr[BITBUFSIZE];
    TastatEnc s, copy;
    int ops = (int)random_range(1, 40);
    Word16 bp = 0, kinds[40], a[40], b[40], c[40];
    memset(ptr, 0, sizeof ptr);
    ari_start_encoding_14bits(&s);
    put1("ops", ops);
    for (int k = 0; k < ops; k++) {
        kinds[k] = (Word16)(next_random() % 3);   /* 0 ext, 1 sign, 2 range */
        a[k] = (Word16)random_range(0, 26);       /* symbol */
        b[k] = (Word16)random_range(0, 16382);    /* range low / sign */
        c[k] = (Word16)random_range(b[k] + 2, 16384); /* an interval at least 2/16384 wide, like a model's symbol */
    }
    Word16 finish = (Word16)(next_random() % 3);  /* 0 done, 1 done_cbr, 2 neither */
    Word16 budget = (Word16)random_range(60, 400);
    put16("kinds", kinds, ops); put16("a", a, ops); put16("b", b, ops); put16("c", c, ops);
    put1("finish", finish); put1("budget", budget);
    arrow();
    /* CBR (finish 1): sign and range run against the bit budget, and the encoder stops while the
     * budget still has room for the 16 bits of the final flush, as a budgeted caller does */
    Word16 bits_limit = finish == 1 ? budget : 32767;
    for (int k = 0; k < ops; k++) {
        if (finish == 1 && bp + s.vobf + 16 >= budget) break;
        /* the extended-table encoder has no budget: a CBR sequence uses sign and range only */
        switch (finish == 1 && kinds[k] == 0 ? 1 : kinds[k]) {
        case 0: bp = ari_encode_14bits_ext(ptr, bp, &s, a[k], (const UWord16 *)cf_se00_tab); break;
        case 1: bp = ari_encode_14bits_sign(ptr, bp, bits_limit, &s, (Word16)(b[k] & 1)); break;
        default: bp = ari_encode_14bits_range(ptr, bp, bits_limit, &s, b[k], c[k]); break;
        }
    }
    put1("overflow", ari_encode_overflow(&s));
    ari_copy_states(&s, &copy);
    put1("copy_low", copy.low); put1("copy_high", copy.high); put1("copy_vobf", copy.vobf);
    if (finish == 0) bp = ari_done_encoding_14bits(ptr, bp, &s);
    else if (finish == 1) {
        bp = ari_done_cbr_encoding_14bits(ptr, bp, budget, &s);
    }
    put1("bp", bp); put1("low", s.low); put1("high", s.high); put1("vobf", s.vobf);
    put16("bits", ptr, bp > 0 && bp < BITBUFSIZE ? bp : 0);
    end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "scf_sequence")) case_scf_sequence();
        else if (!strcmp(argv[2], "ari_sequence")) case_ari_sequence();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
