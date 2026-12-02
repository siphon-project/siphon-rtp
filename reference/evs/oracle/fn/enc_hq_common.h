/* Shared helpers of the HQ encoder oracles (enc_hq_*.c): a zeroed encoder state with an indice list,
 * and printing of the list, the range coder and the lists of numbers. */
#ifndef ENC_HQ_COMMON_H
#define ENC_HQ_COMMON_H

#include "harness.h"
#include "options.h"
#include "cnst_fx.h"
#include "rom_com_fx.h"
#include "rom_enc_fx.h"
#include "prot_fx.h"
#include "stl.h"

static Indice_fx hq_list[MAX_NUM_INDICES];

static Encoder_State_fx *hq_new_state(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    memset(hq_list, 0, sizeof(hq_list));
    st->ind_list_fx = hq_list;
    reset_indices_enc_fx(st);
    return st;
}

static void put_ll(const char *name, const long long *x, int n)
{
    printf(" %s=", name);
    for (int i = 0; i < n; i++) printf(i ? ",%lld" : "%lld", x[i]);
}

static void put_u32(const char *name, const UWord32 *x, int n)
{
    printf(" %s=", name);
    for (int i = 0; i < n; i++) printf(i ? ",%u" : "%u", (unsigned)x[i]);
}

/* The indices that were pushed: the used slots in order, and the counters. */
static void put_indices(const Encoder_State_fx *st)
{
    int first = 1;
    printf(" ind_value=");
    for (int i = 0; i < MAX_NUM_INDICES; i++) {
        if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%u" : ",%u", (unsigned)st->ind_list_fx[i].value); first = 0; }
    }
    first = 1;
    printf(" ind_bits=");
    for (int i = 0; i < MAX_NUM_INDICES; i++) {
        if (st->ind_list_fx[i].nb_bits != -1) { printf(first ? "%d" : ",%d", st->ind_list_fx[i].nb_bits); first = 0; }
    }
    put1("next_ind", st->next_ind_fx);
    put1("last_ind", st->last_ind_fx);
    put1("nb_bits_tot", st->nb_bits_tot_fx);
}

static void put_rc(const Encoder_State_fx *st)
{
    put1("rc_low", (unsigned)st->rc_low_fx);
    put1("rc_range", (unsigned)st->rc_range_fx);
    put1("rc_cache", st->rc_cache_fx);
    put1("rc_carry", st->rc_carry_fx);
    put1("rc_carry_count", st->rc_carry_count_fx);
    put1("rc_num_bits", st->rc_num_bits_fx);
    put1("rc_tot_bits", st->rc_tot_bits_fx);
    put1("rc_offset", st->rc_offset_fx);
}

#endif
