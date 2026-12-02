/* Function-level oracle for `dotprod_satcont` of lib_enc/acelp_core_switch_enc_fx.c (static in the
 * reference, reached by including its source): the dot product that rescales its inputs by 2 bits
 * until the accumulation no longer raises the global Overflow. The conformance sequences' speech
 * is too quiet to saturate it, so the rescaling loop is driven here with signals up to full scale.
 *
 *   fn_enc_acelp_core_switch corpus dotprod_satcont COUNT SEED
 */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"

#include "../../c-code/lib_enc/acelp_core_switch_enc_fx.c"

static void case_dotprod_satcont(void)
{
    Word16 x[L_FRAME48k], y[L_FRAME48k], qo = 0;
    static const Word16 lengths[] = {100, 200, 300, 360, 16, 17, 1, 2};
    Word16 len = lengths[next_random() % (sizeof(lengths) / sizeof(lengths[0]))];
    Word16 delta = (Word16)random_range(1, 3);
    Word16 qx = (Word16)random_range(0, 3), qy = (Word16)random_range(0, 3);
    int magnitude_x = 1 << random_range(0, 15), magnitude_y = 1 << random_range(0, 15);
    Word16 ener;
    if (magnitude_x > 32767) magnitude_x = 32767;
    if (magnitude_y > 32767) magnitude_y = 32767;
    random_signal(x, len, magnitude_x);
    random_signal(y, len, magnitude_y);
    switch (next_random() % 6) {
        case 0: for (int i = 0; i < len; i++) { x[i] = 32767; y[i] = 32767; } break;
        case 1: for (int i = 0; i < len; i++) { x[i] = -32768; y[i] = -32768; } break;
        case 2: for (int i = 0; i < len; i++) { x[i] = 0; } break;
        case 3: memcpy(y, x, sizeof(Word16) * len); break;
        default: break;
    }
    put1("len", len); put1("delta", delta); put1("qx", qx); put1("qy", qy);
    put16("x", x, len); put16("y", y, len);
    ener = dotprod_satcont(x, y, qx, qy, &qo, len, delta);
    arrow(); put1("ener", ener); put1("qo", qo); end_line();
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    seed_random(argv[4]);
    for (long i = 0, n = atol(argv[3]); i < n; i++) {
        if (!strcmp(argv[2], "dotprod_satcont")) case_dotprod_satcont();
        else { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    }
    return 0;
}
