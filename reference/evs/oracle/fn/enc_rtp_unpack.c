/*
 * The reference's own RTP depacketizer (lib_dec/evs_rtp_payload.c, TS 26.445 Annex A) as an oracle
 * for the payloads the Rust encoder writes. Reads one payload per line on stdin as
 *
 *     <hf_only 0|1> <payload as hex>
 *
 * and prints, per frame the payload carries,
 *
 *     F <index> <amr_wb_io 0|1> <frame type> <q bit 0|1> <size in bits> <frame octets as hex>
 *
 * then `END`, or `ERR` if the reference refuses the payload. For a compact AMR-WB IO frame the
 * octets are in the order of the storage format (the reference moves d(0) back to the front).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "evs_rtp_payload.h"

int main(void)
{
    static char line[16384];
    static char payload[8192];
    while (fgets(line, sizeof line, stdin)) {
        int hf_only = line[0] == '1';
        size_t size = 0;
        for (const char *p = line + 2; p[0] && p[1] && p[0] != '\n'; p += 2) {
            unsigned value;
            if (sscanf(p, "%2x", &value) != 1) break;
            payload[size++] = (char)value;
        }
        uint16_t index = 0;
        bool follow = true;
        bool ok = true;
        static char out[65536];
        out[0] = 0;
        while (follow) {
            bool io, q;
            uint16_t ft, bits;
            unsigned char *frame = NULL;
            static unsigned char scratch[8192];
            /* the compact AMR-WB IO form writes into the buffer the pointer points at */
            frame = scratch;
            if (!evsPayload_unpackFrame(hf_only, payload, (uint16_t)size, index, &io, &follow, &ft, &q, &frame, &bits)) {
                ok = false;
                break;
            }
            char entry[8192];
            int n = snprintf(entry, sizeof entry, "F %u %d %u %d %u ", index, io, ft, q, bits);
            for (unsigned i = 0; i < (bits + 7u) / 8u; i++)
                n += snprintf(entry + n, sizeof entry - n, "%02x", frame[i]);
            strcat(out, entry);
            strcat(out, "\n");
            index++;
        }
        fputs(ok ? out : "ERR\n", stdout);
        fputs(ok ? "END\n" : "", stdout);
        fflush(stdout);
    }
    return 0;
}
