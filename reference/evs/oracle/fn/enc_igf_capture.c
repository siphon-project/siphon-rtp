/* build-flags: -Wl,--wrap=IGFEncApplyMono -Wl,--wrap=IGFEncWriteBitstream -Wl,--wrap=IGFEncConcatenateBitstream -Wl,--wrap=IGFEncWriteConcatenatedBitstream -Wl,--wrap=IGFEncResetTCX10BitCounter -Wl,--wrap=IGFEncSetMode */
/* Captures the calls of the IGF encoder (lib_enc/igf_enc.c, with igf_scf_enc.c and ari_enc.c below it)
 * of a real encoder run (lib_enc/encoder.c, compiled in unchanged as `reference_encoder_main`), so the
 * Rust port is proven on the inputs and states the encoder actually produces.
 *
 *   fn_enc_igf_capture run FUNCTION STRIDE MAX_RECORDS <EVS_cod arguments>
 *
 * FUNCTION is one of apply_mono, write_bitstream, concatenate, write_concatenated, reset_counter,
 * set_mode. Every STRIDE-th call is recorded, up to MAX_RECORDS records, one line each,
 * `inputs -> outputs` in the format of harness.h. The IGF instance is printed whole before (` in.h.`)
 * and after (` st.h.`) the call in the format of enc_state_dump.h; the bit rate, bandwidth mode and RF
 * mode IGFEncSetMode last saw are printed as `rate`, `mode`, `rf` (they pick the SCF coder's ROM
 * tables). The list of indices is printed as the entries a call wrote (`written_value`,
 * `written_bits`, from `next_ind` before the call).
 *
 * After every recorded apply_mono / write_bitstream call a "twin" call on a copy of the instance
 * and the arguments, with the branches the conformance inputs rarely reach flipped (attack present,
 * TNS active, TCX20 or not, last core ACELP, grid, independent flag, no list of indices, a counter of
 * its own), is recorded as well, tagged `twin=1`. The encoder's own console output is discarded. */
#include <math.h>
#include <fcntl.h>
#include <unistd.h>

#include "enc_state_dump.h"

#define main reference_encoder_main
#include "../../c-code/lib_enc/encoder.c"
#undef main

static const char *capture_function;
static long capture_stride = 1, capture_max = 0, capture_calls = 0, capture_records = 0;
static int capture_stdout = -1, capture_null = -1;
static Word32 last_rate = 0;
static Word16 last_mode = 0, last_rf = 0;

static void out_begin(void) { fflush(stdout); dup2(capture_stdout, 1); }
static void out_end(void) { fflush(stdout); dup2(capture_null, 1); }

static int wanted(void)
{
    int record = capture_calls % capture_stride == 0;
    capture_calls++;
    return record && capture_records < capture_max;
}

static void finished(void)
{
    if (++capture_records >= capture_max) { fflush(stdout); exit(0); }
}

static void put_configuration(void)
{
    put1("rate", last_rate);
    put1("mode", last_mode);
    put1("rf", last_rf);
}

static void put_written(const Encoder_State_fx *st, Word16 first, Word16 next)
{
    Word16 value[1953], bits[1953];
    int n = next - first;
    if (n < 0 || n > 1953) n = 0;
    for (int i = 0; i < n; i++) { value[i] = (Word16)st->ind_list_fx[first + i].value; bits[i] = st->ind_list_fx[first + i].nb_bits; }
    put1("written", n);
    put16("written_value", value, n);
    put16("written_bits", bits, n);
}

void __real_IGFEncSetMode(const IGF_ENC_INSTANCE_HANDLE hInstance, const Word32 bitRate, const Word16 mode, const Word16 rf_mode);
void __wrap_IGFEncSetMode(const IGF_ENC_INSTANCE_HANDLE hInstance, const Word32 bitRate, const Word16 mode, const Word16 rf_mode)
{
    last_rate = bitRate; last_mode = mode; last_rf = rf_mode;
    int record = !strcmp(capture_function, "set_mode") && wanted();
    if (record) {
        out_begin();
        put_configuration();
        rd_dump_IgfEncInstance("in.h.", hInstance);
        out_end();
    }
    __real_IGFEncSetMode(hInstance, bitRate, mode, rf_mode);
    if (record) {
        out_begin();
        arrow();
        rd_dump_IgfEncInstance("st.h.", hInstance);
        end_line();
        out_end();
        finished();
    }
}

static Encoder_State_fx twin_state;
static Word32 twin_mdct[N_MAX], twin_power[N_MAX];

void __real_IGFEncApplyMono(const IGF_ENC_INSTANCE_HANDLE hInstance, const Word16 igfGridIdx, Encoder_State_fx *st, Word32 *pMDCTSpectrum, Word16 MDCTSpectrum_e, Word32 *pPowerSpectrum, Word16 PowerSpectrum_e, Word16 isTCX20, Word16 isTNSActive, Word16 last_core_acelp);

static void apply_mono_record(IGF_ENC_INSTANCE *h, Word16 grid, Word16 attack, Word32 *mdct, Word16 mdct_e, Word32 *power, Word16 power_e, Word16 tcx20, Word16 tns, Word16 acelp, int twin)
{
    int n = h->igfData.igfInfo.grid[grid].infoGranuleLen;
    put_configuration();
    put1("twin", twin);
    put1("grid", grid);
    put1("attack", attack);
    put1("mdct_e", mdct_e);
    put1("has_power", power != NULL);
    put1("power_e", power_e);
    put1("tcx20", tcx20);
    put1("tns", tns);
    put1("acelp", acelp);
    put1("n", n);
    put1("carry_in", Carry);
    put32("mdct", mdct, n);
    if (power) put32("power", power, n); else put32("power", NULL, 0);
    rd_dump_IgfEncInstance("in.h.", h);
}

void __wrap_IGFEncApplyMono(const IGF_ENC_INSTANCE_HANDLE hInstance, const Word16 igfGridIdx, Encoder_State_fx *st, Word32 *pMDCTSpectrum, Word16 MDCTSpectrum_e, Word32 *pPowerSpectrum, Word16 PowerSpectrum_e, Word16 isTCX20, Word16 isTNSActive, Word16 last_core_acelp)
{
    int record = !strcmp(capture_function, "apply_mono") && wanted();
    Word16 attack = st->transientDetection.transientDetector.bIsAttackPresent;
    int n = hInstance->igfData.igfInfo.grid[igfGridIdx].infoGranuleLen;
    if (record) {
        out_begin();
        apply_mono_record(hInstance, igfGridIdx, attack, pMDCTSpectrum, MDCTSpectrum_e, pPowerSpectrum, PowerSpectrum_e, isTCX20, isTNSActive, last_core_acelp, 0);
        out_end();
    }
    /* the twin works on copies of everything, taken before the real call */
    IGF_ENC_INSTANCE *twin_instance = NULL;
    if (record) {
        twin_instance = malloc(sizeof(IGF_ENC_INSTANCE));
        memcpy(twin_instance, hInstance, sizeof(IGF_ENC_INSTANCE));
        memcpy(twin_mdct, pMDCTSpectrum, sizeof(Word32) * n);
        if (pPowerSpectrum) memcpy(twin_power, pPowerSpectrum, sizeof(Word32) * n);
    }
    __real_IGFEncApplyMono(hInstance, igfGridIdx, st, pMDCTSpectrum, MDCTSpectrum_e, pPowerSpectrum, PowerSpectrum_e, isTCX20, isTNSActive, last_core_acelp);
    if (record) {
        out_begin();
        arrow();
        put1("carry_out", Carry);
        put32("mdct", pMDCTSpectrum, n);
        if (pPowerSpectrum) put32("power", pPowerSpectrum, n); else put32("power", NULL, 0);
        rd_dump_IgfEncInstance("st.h.", hInstance);
        end_line();

        /* twin: flip the branch controls, keep the data */
        Word16 t_grid = igfGridIdx, t_attack = (Word16)(attack ? 0 : (next_random() % 3 == 0)), t_tcx20 = isTCX20, t_tns = isTNSActive, t_acelp = last_core_acelp;
        Word32 *t_power = pPowerSpectrum ? twin_power : NULL;
        if (next_random() & 1) t_tns = (Word16)!isTNSActive;
        if (next_random() & 1) t_acelp = (Word16)!last_core_acelp;
        if (next_random() % 3 == 0) t_tcx20 = (Word16)!isTCX20;
        if (next_random() % 4 == 0) t_power = NULL;
        if (next_random() % 3 == 0) twin_instance->igfData.wasTransient = (Word16)(next_random() & 1);
        {   /* same granule length for the other grids is not guaranteed: keep the grid unless the data covers it */
            Word16 other = (Word16)(next_random() % 3);
            if (twin_instance->igfData.igfInfo.grid[other].infoGranuleLen <= n && twin_instance->igfData.igfInfo.grid[other].stopSfb > 0) t_grid = other;
        }
        int tn = twin_instance->igfData.igfInfo.grid[t_grid].infoGranuleLen;
        if (tn > n) tn = n;
        twin_state.transientDetection.transientDetector.bIsAttackPresent = t_attack;
        /* the block-floating-point scale is a free parameter: shift both exponents together, so the quantised
         * gains reach both clamps (0 and 91); thin out lines so they fall on either side of the erosion threshold */
        Word16 t_mdct_e = MDCTSpectrum_e, t_power_e = PowerSpectrum_e;
        if (next_random() % 3 == 0) {
            Word16 delta = (Word16)random_range(-6, 24);
            t_mdct_e = (Word16)(t_mdct_e + delta);
            t_power_e = (Word16)(t_power_e + delta);
        }
        if (t_power && next_random() % 2 == 0) {
            int shift = (int)random_range(1, 24), zero_every = (int)random_range(2, 9);
            for (int i = 0; i < tn; i++) twin_power[i] = (next_random() % (unsigned)zero_every == 0) ? 0 : (twin_power[i] >> (next_random() % (unsigned)(shift + 1)));
        }
        if (next_random() % 4 == 0) {
            int zero_every = (int)random_range(2, 6);
            for (int i = 0; i < tn; i++) if (next_random() % (unsigned)zero_every == 0) twin_mdct[i] = 0;
        }
        /* a power spectrum NULL for the grid a TCX20 call uses is a different path: the reference allows it */
        apply_mono_record(twin_instance, t_grid, t_attack, twin_mdct, t_mdct_e, t_power, t_power_e, t_tcx20, t_tns, t_acelp, 1);
        __real_IGFEncApplyMono(twin_instance, t_grid, &twin_state, twin_mdct, t_mdct_e, t_power, t_power_e, t_tcx20, t_tns, t_acelp);
        arrow();
        put1("carry_out", Carry);
        put32("mdct", twin_mdct, tn);
        if (t_power) put32("power", t_power, tn); else put32("power", NULL, 0);
        rd_dump_IgfEncInstance("st.h.", twin_instance);
        end_line();
        free(twin_instance);
        out_end();
        finished();
    }
}

Word16 __real_IGFEncWriteBitstream(const IGF_ENC_INSTANCE_HANDLE hInstance, Encoder_State_fx *st, Word16 *pBitOffset, const Word16 igfGridIdx, const Word16 isIndepFlag);
Word16 __wrap_IGFEncWriteBitstream(const IGF_ENC_INSTANCE_HANDLE hInstance, Encoder_State_fx *st, Word16 *pBitOffset, const Word16 igfGridIdx, const Word16 isIndepFlag)
{
    int record = !strcmp(capture_function, "write_bitstream") && wanted();
    int aliased = pBitOffset == &hInstance->infoTotalBitsPerFrameWritten;
    Word16 first = st ? st->next_ind_fx : 0;
    IGF_ENC_INSTANCE *twin_instance = NULL;
    if (record) {
        out_begin();
        put_configuration();
        put1("twin", 0);
        put1("grid", igfGridIdx);
        put1("indep", isIndepFlag);
        put1("has_list", st != NULL);
        put1("aliased", aliased);
        put1("offset", *pBitOffset);
        put1("next_ind", first);
        put1("nb_bits_tot", st ? st->nb_bits_tot_fx : 0);
        rd_dump_IgfEncInstance("in.h.", hInstance);
        out_end();
        twin_instance = malloc(sizeof(IGF_ENC_INSTANCE));
        memcpy(twin_instance, hInstance, sizeof(IGF_ENC_INSTANCE));
    }
    Word16 result = __real_IGFEncWriteBitstream(hInstance, st, pBitOffset, igfGridIdx, isIndepFlag);
    if (record) {
        out_begin();
        arrow();
        put1("result", result);
        put1("offset_after", *pBitOffset);
        put1("next_ind_after", st ? st->next_ind_fx : 0);
        put1("nb_bits_tot_after", st ? st->nb_bits_tot_fx : 0);
        if (st) put_written(st, first, st->next_ind_fx); else put1("written", 0);
        rd_dump_IgfEncInstance("st.h.", hInstance);
        end_line();

        /* twin: no list of indices (bits only counted), a counter of its own, other grid / independence */
        Word16 t_grid = igfGridIdx, t_indep = (Word16)(next_random() & 1), counter = (Word16)random_range(0, 200);
        Word16 other = (Word16)(next_random() % 3);
        if (twin_instance->igfData.igfInfo.grid[other].stopSfb > 0) t_grid = other;
        if (next_random() & 1) twin_instance->flatteningTrigger = (Word16)(next_random() & 1);
        /* an all-zero envelope (the counting path saves, resets and restores the coder context) and a
         * coder context of its own: t counts the blocks since the last independent one, prev is the last vector */
        if (next_random() % 4 == 0) memset(twin_instance->igfData.igfScfQuantized, 0, sizeof(twin_instance->igfData.igfScfQuantized));
        twin_instance->igfData.hIGFSCFArithEnc.t = (Word16)random_range(0, 3);
        for (int i = 0; i < 64; i++) twin_instance->igfData.hIGFSCFArithEnc.prev[i] = (Word16)random_range(0, 91);
        for (int p = 0; p < 5; p++) if (next_random() % 3 == 0) twin_instance->igfData.igfCurrWhiteningLevel[p] = (Word16)random_range(0, 2);
        put_configuration();
        put1("twin", 1);
        put1("grid", t_grid);
        put1("indep", t_indep);
        put1("has_list", 0);
        put1("aliased", 0);
        put1("offset", counter);
        put1("next_ind", 0);
        put1("nb_bits_tot", 0);
        rd_dump_IgfEncInstance("in.h.", twin_instance);
        Word16 twin_result = __real_IGFEncWriteBitstream(twin_instance, NULL, &counter, t_grid, t_indep);
        arrow();
        put1("result", twin_result);
        put1("offset_after", counter);
        put1("next_ind_after", 0);
        put1("nb_bits_tot_after", 0);
        put1("written", 0);
        rd_dump_IgfEncInstance("st.h.", twin_instance);
        end_line();
        free(twin_instance);
        out_end();
        finished();
    }
    return result;
}

void __real_IGFEncConcatenateBitstream(const IGF_ENC_INSTANCE_HANDLE hInstance, Word16 bsBits, Word16 *next_ind, Word16 *nb_bits, Indice_fx *ind_list_fx);
void __wrap_IGFEncConcatenateBitstream(const IGF_ENC_INSTANCE_HANDLE hInstance, Word16 bsBits, Word16 *next_ind, Word16 *nb_bits, Indice_fx *ind_list_fx)
{
    int record = !strcmp(capture_function, "concatenate") && wanted();
    if (record) {
        Word16 value[1953], bits[1953];
        int first = *next_ind - bsBits, n = bsBits;
        if (first < 0 || n < 0 || first + n > 1953) { first = 0; n = 0; }
        for (int i = 0; i < n; i++) { value[i] = (Word16)ind_list_fx[first + i].value; bits[i] = ind_list_fx[first + i].nb_bits; }
        out_begin();
        put_configuration();
        put1("bs_bits", bsBits);
        put1("next_ind", *next_ind);
        put1("nb_bits", *nb_bits);
        put1("count", n);
        put16("list_value", value, n);
        put16("list_bits", bits, n);
        rd_dump_IgfEncInstance("in.h.", hInstance);
        out_end();
    }
    __real_IGFEncConcatenateBitstream(hInstance, bsBits, next_ind, nb_bits, ind_list_fx);
    if (record) {
        out_begin();
        arrow();
        put1("next_ind_after", *next_ind);
        put1("nb_bits_after", *nb_bits);
        rd_dump_IgfEncInstance("st.h.", hInstance);
        end_line();
        out_end();
        finished();
    }
}

void __real_IGFEncResetTCX10BitCounter(const IGF_ENC_INSTANCE_HANDLE hInstance);
void __wrap_IGFEncResetTCX10BitCounter(const IGF_ENC_INSTANCE_HANDLE hInstance)
{
    int record = !strcmp(capture_function, "reset_counter") && wanted();
    if (record) {
        out_begin();
        put_configuration();
        rd_dump_IgfEncInstance("in.h.", hInstance);
        out_end();
    }
    __real_IGFEncResetTCX10BitCounter(hInstance);
    if (record) {
        out_begin();
        arrow();
        rd_dump_IgfEncInstance("st.h.", hInstance);
        end_line();
        out_end();
        finished();
    }
}

Word16 __real_IGFEncWriteConcatenatedBitstream(const IGF_ENC_INSTANCE_HANDLE hInstance, void *st);
Word16 __wrap_IGFEncWriteConcatenatedBitstream(const IGF_ENC_INSTANCE_HANDLE hInstance, void *st)
{
    int record = !strcmp(capture_function, "write_concatenated") && wanted();
    Encoder_State_fx *state = (Encoder_State_fx *)st;
    Word16 first = state->next_ind_fx;
    if (record) {
        out_begin();
        put_configuration();
        put1("next_ind", first);
        put1("nb_bits_tot", state->nb_bits_tot_fx);
        rd_dump_IgfEncInstance("in.h.", hInstance);
        out_end();
    }
    Word16 result = __real_IGFEncWriteConcatenatedBitstream(hInstance, st);
    if (record) {
        out_begin();
        arrow();
        put1("result", result);
        put1("next_ind_after", state->next_ind_fx);
        put1("nb_bits_tot_after", state->nb_bits_tot_fx);
        put_written(state, first, state->next_ind_fx);
        rd_dump_IgfEncInstance("st.h.", hInstance);
        end_line();
        out_end();
        finished();
    }
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 9 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: run FUNCTION STRIDE MAX_RECORDS EVS_cod-arguments\n");
        return 2;
    }
    capture_function = argv[2];
    seed_random("26442");
    capture_stride = atol(argv[3]);
    capture_max = atol(argv[4]);
    argv[4] = argv[0];
    fflush(stdout);
    capture_stdout = dup(1);
    capture_null = open("/dev/null", O_WRONLY);
    dup2(capture_null, 1);
    reference_encoder_main(argc - 4, argv + 4);
    return 0;
}
