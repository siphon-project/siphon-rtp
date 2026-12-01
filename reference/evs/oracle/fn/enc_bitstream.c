/* Function-level oracle for lib_com/bitstream_fx.c, the encoder's half: the list of indices
 * (push_indice_fx, push_next_indice_fx, push_next_bits_fx, reset_indices_enc_fx) and its
 * serialisation (indices_to_serial, indices_to_serial_generic, write_indices_fx with its G.192 and
 * MIME outputs).
 *
 *   corpus lists COUNT SEED     a random sequence of pushes; the list, next_ind, last_ind and the
 *                               total bit count afterwards
 *   corpus serial COUNT SEED    indices_to_serial on a list of an EVS primary or AMR-WB IO frame size
 *   corpus generic COUNT SEED   indices_to_serial_generic from a random bit offset of a frame
 *   corpus write COUNT SEED     indices_to_serial + write_indices_fx into a memory stream, G.192 and MIME
 */
#include "harness.h"
#include "../../c-code/lib_com/bitstream_fx.c"

#define MAX_OPS 24
#define MAX_PUSHED_BITS 70

static Indice_fx list_storage[MAX_NUM_INDICES];

static Encoder_State_fx *new_state(void)
{
    Encoder_State_fx *st = calloc(1, sizeof(Encoder_State_fx));
    memset(list_storage, 0, sizeof(list_storage));
    st->ind_list_fx = list_storage;
    reset_indices_enc_fx(st);
    return st;
}

static void put_bytes(const char *name, const UWord8 *x, int n)
{
    printf(" %s=", name);
    for (int i = 0; i < n; i++) printf(i ? ",%u" : "%u", x[i]);
}

/* The slots 0..used of the list as two columns, and the state's counters. */
static void put_list(const Encoder_State_fx *st, int used)
{
    printf(" value=");
    for (int i = 0; i < used; i++) printf(i ? ",%u" : "%u", (unsigned)st->ind_list_fx[i].value);
    printf(" nb_bits=");
    for (int i = 0; i < used; i++) printf(i ? ",%d" : "%d", st->ind_list_fx[i].nb_bits);
    put1("next_ind", st->next_ind_fx);
    put1("last_ind", st->last_ind_fx);
    put1("nb_bits_tot", st->nb_bits_tot_fx);
}

/* One random value of an indice of nb_bits (sometimes with garbage above the width, which the
 * serialisers must ignore). */
static UWord16 random_value(int nb_bits)
{
    UWord16 value = (UWord16)next_random();
    if (nb_bits < 16 && (next_random() & 3)) value &= (UWord16)((1u << nb_bits) - 1);
    return value;
}

/* A random list of ops applied to a fresh state; prints the ops as inputs. Returns the highest used slot + 1. */
static int random_pushes(Encoder_State_fx *st, int allow_bits)
{
    int kinds[MAX_OPS], ids[MAX_OPS], widths[MAX_OPS], values[MAX_OPS];
    Word16 bits[MAX_OPS * MAX_PUSHED_BITS];
    int bit_count = 0, used = 0;
    int ops = random_range(1, MAX_OPS);
    for (int i = 0; i < ops; i++) {
        int kind = random_range(0, allow_bits ? 2 : 1);
        kinds[i] = kind;
        ids[i] = random_range(0, 60);
        widths[i] = kind == 2 ? random_range(1, MAX_PUSHED_BITS) : random_range(1, 16);
        values[i] = random_value(widths[i]);
        if (kind == 2) for (int k = 0; k < widths[i]; k++) bits[bit_count++] = (Word16)(next_random() & 1);
    }
    {
        long long k[MAX_OPS], d[MAX_OPS], w[MAX_OPS], v[MAX_OPS];
        for (int i = 0; i < ops; i++) { k[i] = kinds[i]; d[i] = ids[i]; w[i] = widths[i]; v[i] = values[i]; }
        printf(" kind="); for (int i = 0; i < ops; i++) printf(i ? ",%lld" : "%lld", k[i]);
        printf(" id="); for (int i = 0; i < ops; i++) printf(i ? ",%lld" : "%lld", d[i]);
        printf(" width="); for (int i = 0; i < ops; i++) printf(i ? ",%lld" : "%lld", w[i]);
        printf(" value="); for (int i = 0; i < ops; i++) printf(i ? ",%lld" : "%lld", v[i]);
        put16("bits", bits, bit_count > 0 ? bit_count : 0);
    }
    bit_count = 0;
    for (int i = 0; i < ops; i++) {
        int before = st->next_ind_fx;
        if (kinds[i] == 0) {
            /* the slot push_indice_fx takes: the next one for a repeated id, else the first free from id */
            int slot = (st->last_ind_fx == ids[i]) ? st->next_ind_fx : ids[i];
            while (st->last_ind_fx != ids[i] && st->ind_list_fx[slot].nb_bits != -1) slot++;
            push_indice_fx(st, (Word16)ids[i], (UWord16)values[i], (Word16)widths[i]);
            if (slot + 1 > used) used = slot + 1;
        } else if (kinds[i] == 1) {
            push_next_indice_fx(st, (UWord16)values[i], (Word16)widths[i]);
            if (before + 1 > used) used = before + 1;
        } else {
            push_next_bits_fx(st, bits + bit_count, (Word16)widths[i]);
            bit_count += widths[i];
            if (st->next_ind_fx > used) used = st->next_ind_fx;
        }
    }
    return used + 2; /* two free slots after the last used one show up as -1 */
}

static void case_lists(void)
{
    Encoder_State_fx *st = new_state();
    int used = random_pushes(st, 1);
    arrow();
    put_list(st, used);
    end_line();
    free(st);
}

/* A list of indices of exactly nb_bits bits in total (widths 1..16). */
static void fill_list(Encoder_State_fx *st, int nb_bits)
{
    int remaining = nb_bits;
    while (remaining > 0) {
        int width = random_range(1, remaining < 16 ? remaining : 16);
        push_next_indice_fx(st, random_value(width), (Word16)width);
        remaining -= width;
    }
}

static void put_list_inputs(const Encoder_State_fx *st)
{
    put_list(st, st->next_ind_fx);
}

static const int amrwb_rates[] = {6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850, 1750};

static void case_serial(void)
{
    Encoder_State_fx *st = new_state();
    UWord8 frame[(MAX_BITS_PER_FRAME + 7) >> 3];
    Word16 frame_size = -1;
    int amr_wb = next_random() & 1;
    int nb_bits;
    st->Opt_AMR_WB_fx = (Word16)amr_wb;
    if (amr_wb) {
        int mode = (int)(next_random() % 10);
        nb_bits = amrwb_rates[mode] / 50;
        /* the CMI of a SID_UPDATE is the rate of the active frame it follows */
        st->total_brate_fx = amrwb_rates[next_random() % 9];
    } else {
        nb_bits = random_range(1, 640);
        st->total_brate_fx = 13200;
    }
    fill_list(st, nb_bits);
    memset(frame, 0xA5, sizeof(frame));
    put1("opt_amr_wb", amr_wb);
    put1("total_brate", st->total_brate_fx);
    put_list_inputs(st);
    indices_to_serial(st, frame, &frame_size);
    arrow();
    put1("frame_size", frame_size);
    put_bytes("frame", frame, (frame_size + 7) >> 3);
    end_line();
    free(st);
}

static void case_generic(void)
{
    Encoder_State_fx *st = new_state();
    UWord8 frame[(MAX_BITS_PER_FRAME + 7) >> 3 ];
    Word16 frame_size = (Word16)random_range(0, 200);
    int num_indices;
    memset(frame, 0, sizeof(frame));
    for (int i = 0; i < (frame_size >> 3) + 1; i++) frame[i] = (UWord8)next_random();
    fill_list(st, random_range(1, 300));
    /* a free slot in the middle of the list is skipped */
    if (st->next_ind_fx > 3 && (next_random() & 1)) st->ind_list_fx[random_range(0, st->next_ind_fx - 2)].nb_bits = -1;
    num_indices = random_range(0, st->next_ind_fx);
    put1("frame_size_in", frame_size);
    put1("num_indices", num_indices);
    put_bytes("frame_in", frame, (frame_size >> 3) + 1);
    put_list_inputs(st);
    indices_to_serial_generic(st->ind_list_fx, (Word16)num_indices, frame, &frame_size);
    arrow();
    put1("frame_size", frame_size);
    put_bytes("frame", frame, (frame_size + 7) >> 3);
    end_line();
    free(st);
}

static void case_write(void)
{
    Encoder_State_fx *st = new_state();
    UWord8 frame[(MAX_BITS_PER_FRAME + 7) >> 3];
    Word16 frame_size = 0;
    int mime = next_random() & 1;
    int amr_wb = next_random() & 1;
    int nb_bits;
    char *buffer = NULL;
    size_t length = 0;
    FILE *file;
    st->bitstreamformat = mime ? MIME : G192;
    st->Opt_AMR_WB_fx = (Word16)amr_wb;
    if (amr_wb) {
        nb_bits = amrwb_rates[next_random() % 10] / 50;
        st->total_brate_fx = amrwb_rates[next_random() % 9];
    } else {
        static const int primary[] = {56, 144, 160, 192, 264, 328, 488, 640, 960, 1280, 1920, 2560, 48};
        nb_bits = primary[next_random() % (sizeof(primary) / sizeof(primary[0]))];
        st->total_brate_fx = nb_bits * 50;
    }
    fill_list(st, nb_bits);
    put1("mime", mime);
    put1("opt_amr_wb", amr_wb);
    put1("total_brate", st->total_brate_fx);
    put_list_inputs(st);
    if (mime) indices_to_serial(st, frame, &frame_size);
    file = open_memstream(&buffer, &length);
    write_indices_fx(st, file, frame, frame_size);
    fclose(file);
    arrow();
    put_bytes("written", (const UWord8 *)buffer, (int)length);
    put1("next_ind", st->next_ind_fx);
    put1("last_ind", st->last_ind_fx);
    put1("nb_bits_tot", st->nb_bits_tot_fx);
    {
        int free_slots = 0;
        for (int i = 0; i < MAX_NUM_INDICES; i++) free_slots += st->ind_list_fx[i].nb_bits == -1;
        put1("free_slots", free_slots);
    }
    end_line();
    free(buffer);
    free(st);
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "lists")) case_lists();
        else if (!strcmp(argv[2], "serial")) case_serial();
        else if (!strcmp(argv[2], "generic")) case_generic();
        else if (!strcmp(argv[2], "write")) case_write();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
