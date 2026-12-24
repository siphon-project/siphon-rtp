/*
 * Run one complete T.38 fax session between two spandsp T.38 terminals and record every IFP packet.
 *
 * This is fixture tooling, not part of siphon-rtp: it builds only inside the container in this
 * directory, links the distribution's spandsp, and its output (the IFP log and the received TIFF) is
 * what gets committed. siphon-rtp itself never links any C.
 *
 * The caller (side A) sends a TIFF-F file, the answerer (side B) receives it. Both run on one logical
 * sample clock advanced in 20 ms ticks, so the timestamps in the log are deterministic. Packets are
 * queued and delivered between ticks, never from inside the transmit callback, so neither terminal
 * is re-entered while it is still sending.
 *
 * Log format, one line per IFP packet as transmitted:
 *     <time in samples at 8 kHz> <A|B> <sequence number> <IFP packet as hex>
 * A packet spandsp asks to send `count` times is logged as `count` identical lines with the same
 * sequence number. That is how spandsp's own tests carry repeats (one tx_seq_no per call of the
 * transmit handler), and its receiver drops a copy with the sequence number it just had as a repeat.
 *
 * --lose-fcd FRAME:TIMES[,FRAME:TIMES...] loses packets on the way from A to B: the packet that
 * carries the start of ECM frame FRAME (its address, control, FCD and frame number octets) is not
 * delivered, the first TIMES times A sends such a packet. B sees the sequence gap and marks the frame
 * in progress corrupt, so it has to ask for the frame again (PPR, and CTC after four). A lost packet
 * is logged with a lowercase side letter, "a", and every copy of it is lost.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SPANDSP_EXPOSE_INTERNAL_STRUCTURES
#include <spandsp.h>

#define TICK_SAMPLES 160
#define MAX_SAMPLES (8000 * 60 * 10)
#define QUEUE_CAPACITY 65536
#define MAX_IFP 4096
#define BLOCK_FRAMES 256

typedef struct {
    int from_side; /* 0 = A, 1 = B */
    uint16_t sequence;
    int length;
    uint8_t ifp[MAX_IFP];
} queued_packet_t;

static queued_packet_t queue[QUEUE_CAPACITY];
static int queue_head = 0;
static int queue_tail = 0;

typedef struct {
    int index;
    char name;
    uint16_t next_sequence;
    t38_terminal_state_t *terminal;
    int completed;
    int completion_code;
    t30_stats_t stats;
    char remote_ident[64];
} side_t;

static side_t sides[2];
static int64_t now_samples = 0;
static FILE *log_file = NULL;
static int overflow = 0;
/* Per ECM frame number: how many more times the packet starting that frame is lost. */
static int losses_left[BLOCK_FRAMES];
static int lost_packets = 0;

static uint8_t reverse_bits(uint8_t octet) {
    uint8_t out = 0;
    for (int bit = 0; bit < 8; bit++) {
        out = (uint8_t) ((out << 1) | ((octet >> bit) & 1));
    }
    return out;
}

/* Whether A's packet carries the start of an ECM frame that is to be lost this time. T.38 puts the
 * first transmitted bit of each octet in its most significant bit, so the frame number, sent least
 * significant bit first, appears bit-reversed after address 0xFF, control 0xC0 and FCD 0x60. */
static int lose_packet(const uint8_t *buf, int len) {
    for (int i = 0; i + 4 <= len; i++) {
        if (buf[i] == 0xFF && buf[i + 1] == 0xC0 && buf[i + 2] == 0x60) {
            int frame = reverse_bits(buf[i + 3]);
            if (losses_left[frame] > 0) {
                losses_left[frame]--;
                return 1;
            }
        }
    }
    return 0;
}

static int tx_packet_handler(t38_core_state_t *core, void *user_data, const uint8_t *buf, int len,
                             int count) {
    side_t *side = (side_t *) user_data;
    (void) core;
    if (len <= 0 || len > MAX_IFP) {
        fprintf(stderr, "side %c: IFP length %d out of range\n", side->name, len);
        overflow = 1;
        return -1;
    }
    uint16_t sequence = side->next_sequence++;
    int lost = side->index == 0 && lose_packet(buf, len);
    lost_packets += lost;
    for (int repeat = 0; repeat < count; repeat++) {
        if (lost) {
            fprintf(log_file, "%" PRId64 " a %u ", now_samples, sequence);
            for (int i = 0; i < len; i++) {
                fprintf(log_file, "%02x", buf[i]);
            }
            fputc('\n', log_file);
            continue;
        }
        int next_tail = (queue_tail + 1) % QUEUE_CAPACITY;
        if (next_tail == queue_head) {
            overflow = 1;
            return -1;
        }
        queued_packet_t *packet = &queue[queue_tail];
        packet->from_side = side->index;
        packet->sequence = sequence;
        packet->length = len;
        memcpy(packet->ifp, buf, (size_t) len);
        queue_tail = next_tail;

        fprintf(log_file, "%" PRId64 " %c %u ", now_samples, side->name, packet->sequence);
        for (int i = 0; i < len; i++) {
            fprintf(log_file, "%02x", buf[i]);
        }
        fputc('\n', log_file);
    }
    return 0;
}

static void phase_e_handler(t30_state_t *t30, void *user_data, int completion_code) {
    side_t *side = (side_t *) user_data;
    side->completed = 1;
    side->completion_code = completion_code;
    t30_get_transfer_statistics(t30, &side->stats);
    const char *ident = t30_get_rx_ident(t30);
    snprintf(side->remote_ident, sizeof(side->remote_ident), "%s", ident ? ident : "");
}

static void deliver_queued(void) {
    /* Deliveries can make the peer transmit; those packets wait for the next tick. */
    int end = queue_tail;
    while (queue_head != end) {
        queued_packet_t *packet = &queue[queue_head];
        side_t *peer = &sides[1 - packet->from_side];
        t38_core_rx_ifp_packet(t38_terminal_get_t38_core_state(peer->terminal), packet->ifp,
                               packet->length, packet->sequence);
        queue_head = (queue_head + 1) % QUEUE_CAPACITY;
    }
}

static void write_side_json(FILE *out, const side_t *side, const char *role) {
    const t30_stats_t *stats = &side->stats;
    fprintf(out,
            "  \"%s\": {\"completed\": %s, \"completion_code\": %d, \"completion\": \"%s\", "
            "\"remote_ident\": \"%s\", \"bit_rate\": %d, \"ecm\": %s, \"pages_tx\": %d, "
            "\"pages_rx\": %d, \"width\": %d, \"length\": %d, \"x_resolution_ppm\": %d, "
            "\"y_resolution_ppm\": %d, \"encoding\": %d, \"bad_rows\": %d, "
            "\"ecm_retries\": %d}",
            role, side->completed ? "true" : "false", side->completion_code,
            t30_completion_code_to_str(side->completion_code), side->remote_ident, stats->bit_rate,
            stats->error_correcting_mode ? "true" : "false", stats->pages_tx, stats->pages_rx,
            stats->width, stats->length, stats->x_resolution, stats->y_resolution, stats->encoding,
            stats->bad_rows, stats->error_correcting_mode_retries);
}

static void usage(const char *program) {
    fprintf(stderr,
            "usage: %s --version N --ecm 0|1 --rx-compressions MASK --modems MASK\n"
            "          --tx-file source.tif --rx-file received.tif --log ifp.log --stats stats.json\n"
            "          [--lose-fcd FRAME:TIMES[,FRAME:TIMES...]]\n",
            program);
}

int main(int argc, char **argv) {
    int version = -1, ecm = -1, rx_compressions = -1, modems = -1;
    const char *tx_file = NULL, *rx_file = NULL, *log_path = NULL, *stats_path = NULL;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (strcmp(argv[i], "--version") == 0) version = atoi(argv[i + 1]);
        else if (strcmp(argv[i], "--ecm") == 0) ecm = atoi(argv[i + 1]);
        else if (strcmp(argv[i], "--rx-compressions") == 0) rx_compressions = (int) strtol(argv[i + 1], NULL, 0);
        else if (strcmp(argv[i], "--modems") == 0) modems = (int) strtol(argv[i + 1], NULL, 0);
        else if (strcmp(argv[i], "--tx-file") == 0) tx_file = argv[i + 1];
        else if (strcmp(argv[i], "--rx-file") == 0) rx_file = argv[i + 1];
        else if (strcmp(argv[i], "--log") == 0) log_path = argv[i + 1];
        else if (strcmp(argv[i], "--stats") == 0) stats_path = argv[i + 1];
        else if (strcmp(argv[i], "--lose-fcd") == 0) {
            const char *spec = argv[i + 1];
            while (*spec) {
                int frame, times, used;
                if (sscanf(spec, "%d:%d%n", &frame, &times, &used) != 2 || frame < 0 ||
                    frame >= BLOCK_FRAMES || times < 0) {
                    usage(argv[0]);
                    return 2;
                }
                losses_left[frame] = times;
                spec += used;
                if (*spec == ',') spec++;
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (version < 0 || ecm < 0 || rx_compressions < 0 || modems < 0 || !tx_file || !rx_file ||
        !log_path || !stats_path) {
        usage(argv[0]);
        return 2;
    }

    log_file = fopen(log_path, "w");
    if (!log_file) {
        perror(log_path);
        return 1;
    }

    for (int index = 0; index < 2; index++) {
        side_t *side = &sides[index];
        memset(side, 0, sizeof(*side));
        side->index = index;
        side->name = index == 0 ? 'A' : 'B';
        side->terminal = t38_terminal_init(NULL, index == 0, tx_packet_handler, side);
        if (!side->terminal) {
            fprintf(stderr, "t38_terminal_init failed\n");
            return 1;
        }
        t38_core_state_t *core = t38_terminal_get_t38_core_state(side->terminal);
        t38_set_t38_version(core, version);
        /* T.38 Annex D: UDP transport uses transferred TCF. */
        t38_set_data_rate_management_method(core, T38_DATA_RATE_MANAGEMENT_TRANSFERRED_TCF);
        t30_state_t *t30 = t38_terminal_get_t30_state(side->terminal);
        /* Generic test identities, digits only as T.30 idents allow. */
        t30_set_tx_ident(t30, index == 0 ? "0001" : "0002");
        t30_set_ecm_capability(t30, ecm);
        t30_set_supported_modems(t30, modems);
        t30_set_phase_e_handler(t30, phase_e_handler, side);
        if (index == 0) {
            t30_set_supported_compressions(t30, T30_SUPPORT_T4_1D_COMPRESSION |
                                                    T30_SUPPORT_T4_2D_COMPRESSION |
                                                    T30_SUPPORT_T6_COMPRESSION);
            t30_set_tx_file(t30, tx_file, -1, -1);
        } else {
            t30_set_supported_compressions(t30, rx_compressions);
            t30_set_rx_file(t30, rx_file, -1);
        }
    }

    while (now_samples < MAX_SAMPLES && !(sides[0].completed && sides[1].completed) && !overflow) {
        t38_terminal_send_timeout(sides[0].terminal, TICK_SAMPLES);
        t38_terminal_send_timeout(sides[1].terminal, TICK_SAMPLES);
        deliver_queued();
        now_samples += TICK_SAMPLES;
    }
    fclose(log_file);

    FILE *stats = fopen(stats_path, "w");
    if (!stats) {
        perror(stats_path);
        return 1;
    }
    fprintf(stats, "{\n  \"duration_samples\": %" PRId64 ",\n  \"lost_packets\": %d,\n",
            now_samples, lost_packets);
    write_side_json(stats, &sides[0], "caller_sender");
    fputs(",\n", stats);
    write_side_json(stats, &sides[1], "answerer_receiver");
    fputs("\n}\n", stats);
    fclose(stats);

    int unspent = 0;
    for (int frame = 0; frame < BLOCK_FRAMES; frame++) {
        if (losses_left[frame] > 0) {
            fprintf(stderr, "frame %d: %d losses never happened\n", frame, losses_left[frame]);
            unspent = 1;
        }
    }
    int ok = !overflow && !unspent && sides[0].completed && sides[1].completed &&
             sides[0].completion_code == T30_ERR_OK && sides[1].completion_code == T30_ERR_OK;
    if (!ok) {
        fprintf(stderr, "session did not complete cleanly: A %s, B %s%s\n",
                t30_completion_code_to_str(sides[0].completion_code),
                t30_completion_code_to_str(sides[1].completion_code),
                overflow ? ", packet queue overflow" : "");
    }
    t38_terminal_free(sides[0].terminal);
    t38_terminal_free(sides[1].terminal);
    return ok ? 0 : 1;
}
