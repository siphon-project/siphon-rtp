/* Oracle for the ParamsBitMap tables of lib_com/rom_com_fx.c (the TNS parameter bitmaps), whose
 * entries hold function pointers and so are not generated into evs::rom. Each table prints one
 * line: per entry the number of parameters, nBits, fZeroAllowed and the identity of every function
 * pointer as an index into the lists below (-1 = NULL), and the identity of the sub map.
 * The order of every list is the order of evs::com::parameter_bitmaping's enums. */
#include "harness.h"
#include "prot_fx.h"
#include "rom_com_fx.h"

extern ParamsBitMap const tnsSWBTCX20FilterCoeffBitMap[1], tnsSWBTCX10FilterCoeffBitMap[1], tnsSWBTCX20FilterBitMap[1],
    tnsSWBTCX10FilterBitMap[1], tnsSWBTCX20BitMap[1], tnsSWBTCX10BitMap[1], tnsWBTCX20FilterCoeffBitMap[1],
    tnsWBTCX20FilterBitMap[1];

static const ParamsBitMap *tables[] = {
    tnsSWBTCX20FilterCoeffBitMap, tnsSWBTCX10FilterCoeffBitMap, tnsSWBTCX20FilterBitMap, tnsSWBTCX10FilterBitMap,
    tnsSWBTCX20BitMap,            tnsEnabledSWBTCX20BitMap,     tnsSWBTCX10BitMap,       tnsEnabledSWBTCX10BitMap,
    tnsWBTCX20FilterCoeffBitMap,  tnsWBTCX20FilterBitMap,       tnsEnabledWBTCX20BitMap};
#define NTABLES ((int)(sizeof(tables) / sizeof(tables[0])))

static int table_index(const ParamsBitMap *p)
{
    if (p == NULL) return -1;
    for (int i = 0; i < NTABLES; i++) if (tables[i] == p) return i;
    return -2;
}

/* The six TNS coders in the order of the Rust enum TnsCoder. */
static int bits_id(TGetNumberOfBits f)
{
    TGetNumberOfBits l[] = {GetSWBTCX20TnsFilterCoeffBits, GetSWBTCX10TnsFilterCoeffBits, GetTnsFilterOrderBitsSWBTCX20,
                            GetTnsFilterOrderBitsSWBTCX10, GetWBTCX20TnsFilterCoeffBits, GetTnsFilterOrderBits};
    if (f == NULL) return -1;
    for (int i = 0; i < 6; i++) if (l[i] == f) return i;
    return -2;
}
static int encode_id(TEncodeValue f)
{
    TEncodeValue l[] = {EncodeSWBTCX20TnsFilterCoeff, EncodeSWBTCX10TnsFilterCoeff, EncodeTnsFilterOrderSWBTCX20,
                        EncodeTnsFilterOrderSWBTCX10, EncodeWBTCX20TnsFilterCoeff, EncodeTnsFilterOrder};
    if (f == NULL) return -1;
    for (int i = 0; i < 6; i++) if (l[i] == f) return i;
    return -2;
}
static int decode_id(TDecodeValue f)
{
    TDecodeValue l[] = {DecodeSWBTCX20TnsFilterCoeff, DecodeSWBTCX10TnsFilterCoeff, DecodeTnsFilterOrderSWBTCX20,
                        DecodeTnsFilterOrderSWBTCX10, DecodeWBTCX20TnsFilterCoeff, DecodeTnsFilterOrder};
    if (f == NULL) return -1;
    for (int i = 0; i < 6; i++) if (l[i] == f) return i;
    return -2;
}
/* The five accessors in the order of the Rust enum TnsAccessor. */
static int get_id(TGetParamValue f)
{
    TGetParamValue l[] = {GetTnsEnabled, GetTnsEnabledSingleFilter, GetNumOfTnsFilters, GetTnsFilterOrder, GetTnsFilterCoeff};
    for (int i = 0; i < 5; i++) if (l[i] == f) return i;
    return -2;
}
static int set_id(TSetParamValue f)
{
    TSetParamValue l[] = {SetTnsEnabled, SetTnsEnabledSingleFilter, SetNumOfTnsFilters, SetTnsFilterOrder, SetTnsFilterCoeff};
    for (int i = 0; i < 5; i++) if (l[i] == f) return i;
    return -2;
}

int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "corpus")) { fprintf(stderr, "usage: corpus FUNCTION COUNT SEED\n"); return 2; }
    if (strcmp(argv[2], "tables")) { fprintf(stderr, "unknown function %s\n", argv[2]); return 2; }
    for (int t = 0; t < NTABLES && t < atoi(argv[3]); t++) {
        const ParamsBitMap *m = tables[t];
        put1("table", t);
        put1("n_params", m->nParams);
        arrow();
        for (int i = 0; i < m->nParams; i++) {
            const ParamBitMap *e = &m->params[i];
            char name[64];
            sprintf(name, "entry%d", i);
            Word32 v[9] = {e->nBits, bits_id(e->GetNumberOfBits), e->fZeroAllowed, get_id(e->GetParamValue),
                           set_id(e->SetParamValue), encode_id(e->EncodeValue), decode_id(e->DecodeValue),
                           table_index(e->pSubParamBitMap), 0};
            put32(name, v, 8);
        }
        end_line();
    }
    return 0;
}
