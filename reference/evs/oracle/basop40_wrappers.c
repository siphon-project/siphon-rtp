/* The 40-bit operators of enh40.c are `static __inline`, so they cannot be linked from another
 * object: this translation unit includes the reference's source (its own Mpy_32_*_ss renamed out of
 * the way, basop_oracle links the real ones from enh40.o) and exports one wrapper per operator,
 * which basop_oracle.c calls. */
#define Mpy_32_16_ss oracle_unused_Mpy_32_16_ss
#define Mpy_32_32_ss oracle_unused_Mpy_32_32_ss
#include "enh40.c"

Word40 oracle_L40_mult(Word16 a, Word16 b) { return L40_mult(a, b); }
Word40 oracle_L40_add(Word40 a, Word40 b) { return L40_add(a, b); }
Word40 oracle_L40_mac(Word40 a, Word16 b, Word16 c) { return L40_mac(a, b, c); }
Word40 oracle_L40_shl(Word40 a, Word16 n) { return L40_shl(a, n); }
Word40 oracle_L40_shr(Word40 a, Word16 n) { return L40_shr(a, n); }
Word40 oracle_L40_set(Word40 a) { return L40_set(a); }
UWord16 oracle_Extract40_L(Word40 a) { return Extract40_L(a); }
UWord32 oracle_L_Extract40(Word40 a) { return L_Extract40(a); }
