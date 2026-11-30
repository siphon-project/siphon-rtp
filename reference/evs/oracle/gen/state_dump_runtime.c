/* -------- runtime of the generated state dump -------- */

static unsigned int rd_pattern_state;

static int rd_pattern_next(void)
{
    rd_pattern_state = rd_pattern_state * 1103515245u + 12345u;
    return (int)((rd_pattern_state >> 16) & 0x7fff) - 16384;
}

static void rd_fill_i8(signed char *x, int n) { for (int i = 0; i < n; i++) x[i] = (signed char)rd_pattern_next(); }
static void rd_fill_u8(unsigned char *x, int n) { for (int i = 0; i < n; i++) x[i] = (unsigned char)rd_pattern_next(); }
static void rd_fill_i16(Word16 *x, int n) { for (int i = 0; i < n; i++) x[i] = (Word16)rd_pattern_next(); }
static void rd_fill_u16(UWord16 *x, int n) { for (int i = 0; i < n; i++) x[i] = (UWord16)rd_pattern_next(); }
static void rd_fill_i32(Word32 *x, int n) { for (int i = 0; i < n; i++) x[i] = (Word32)rd_pattern_next() * 65537; }
static void rd_fill_u32(UWord32 *x, int n) { for (int i = 0; i < n; i++) x[i] = (UWord32)((Word32)rd_pattern_next() * 65537); }

static void rd_key(const char *pre, const char *name) { printf(" %s%s=", pre, name); }
static void rd_put1(const char *pre, const char *name, long long v) { rd_key(pre, name); printf("%lld", v); }
#define RD_PUT(suffix, type)                                                                     \
    static void rd_put_##suffix(const char *pre, const char *name, const type *x, int n)          \
    {                                                                                             \
        rd_key(pre, name);                                                                        \
        for (int i = 0; i < n; i++) printf(i ? ",%lld" : "%lld", (long long)x[i]);                 \
    }
RD_PUT(i8, signed char)
RD_PUT(u8, unsigned char)
RD_PUT(i16, Word16)
RD_PUT(u16, UWord16)
RD_PUT(i32, Word32)
RD_PUT(u32, UWord32)
static void rd_put16(const char *pre, const char *name, const Word16 *x, int n) { rd_put_i16(pre, name, x, n); }

/* A ROM table is identified by its first entries (NULL prints empty). */
static void rd_put_rom16(const char *pre, const char *name, const Word16 *x) { rd_put_i16(pre, name, x, x == NULL ? 0 : 8); }
static void rd_put_romp16(const char *pre, const char *name, const PWord16 *x) { rd_put_i16(pre, name, (const Word16 *)x, x == NULL ? 0 : 16); }

static long long rd_tns_table_id(const struct TnsParameters *p)
{
    const struct TnsParameters *tables[] = {tnsParametersIGF32kHz_LowBR, tnsParameters32kHz, tnsParameters32kHz_grouped,
                                            tnsParameters16kHz, tnsParameters16kHz_grouped, tnsParameters48kHz_grouped};
    for (int i = 0; i < 6; i++) if (p == tables[i]) return i;
    return -1;
}

