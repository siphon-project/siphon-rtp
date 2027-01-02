/*
 * Write one of spandsp's modem connect tones as raw 8 kHz signed 16-bit little-endian PCM, after
 * 200 ms of silence, and report as one JSON line what spandsp's own connect-tone detector hears in
 * the file. Runs inside the fixture container only (see run_tones.sh); never part of the build.
 *
 * usage: connect_tones <cng|ced|ans-pr|ansam|ansam-pr> <milliseconds of tone> <output file>
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <spandsp.h>

#define RATE 8000
#define LEAD_SAMPLES (RATE / 5)
#define BLOCK 160

struct tone_kind {
    const char *name;
    int generate;
    int detect;
};

static const struct tone_kind kinds[] = {
    {"cng", MODEM_CONNECT_TONES_FAX_CNG, MODEM_CONNECT_TONES_FAX_CNG},
    {"ced", MODEM_CONNECT_TONES_FAX_CED, MODEM_CONNECT_TONES_FAX_CED_OR_PREAMBLE},
    {"ans-pr", MODEM_CONNECT_TONES_ANS_PR, MODEM_CONNECT_TONES_ANS_PR},
    {"ansam", MODEM_CONNECT_TONES_ANSAM, MODEM_CONNECT_TONES_ANSAM},
    {"ansam-pr", MODEM_CONNECT_TONES_ANSAM_PR, MODEM_CONNECT_TONES_ANSAM_PR},
};

struct report {
    int tone;
    long sample;
    long at;
    int reported;
};

static void on_tone(void *user_data, int code, int level, int delay)
{
    struct report *report = user_data;
    (void) level;
    (void) delay;
    if (code != MODEM_CONNECT_TONES_NONE && !report->reported) {
        report->tone = code;
        report->at = report->sample;
        report->reported = 1;
    }
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s <cng|ced|ans-pr|ansam|ansam-pr> <milliseconds> <output>\n", argv[0]);
        return 2;
    }
    const struct tone_kind *kind = NULL;
    for (size_t index = 0; index < sizeof(kinds) / sizeof(kinds[0]); index++) {
        if (strcmp(kinds[index].name, argv[1]) == 0)
            kind = &kinds[index];
    }
    long tone_samples = atol(argv[2]) * RATE / 1000;
    if (kind == NULL || tone_samples <= 0) {
        fprintf(stderr, "unknown tone or bad length\n");
        return 2;
    }
    long total = LEAD_SAMPLES + tone_samples;
    int16_t *samples = calloc((size_t) total, sizeof(int16_t));
    if (samples == NULL)
        return 1;
    modem_connect_tones_tx_state_t *tx = modem_connect_tones_tx_init(NULL, kind->generate);
    long position = LEAD_SAMPLES;
    while (position < total) {
        int want = (int) ((total - position) < BLOCK ? (total - position) : BLOCK);
        int made = modem_connect_tones_tx(tx, samples + position, want);
        if (made <= 0)
            break;
        position += made;
    }
    modem_connect_tones_tx_free(tx);

    FILE *out = fopen(argv[3], "wb");
    if (out == NULL)
        return 1;
    for (long index = 0; index < total; index++) {
        uint16_t value = (uint16_t) samples[index];
        unsigned char bytes[2] = {(unsigned char) (value & 0xff), (unsigned char) (value >> 8)};
        if (fwrite(bytes, 1, 2, out) != 2)
            return 1;
    }
    if (fclose(out) != 0)
        return 1;

    struct report report = {MODEM_CONNECT_TONES_NONE, 0, -1, 0};
    modem_connect_tones_rx_state_t *rx = modem_connect_tones_rx_init(NULL, kind->detect, on_tone, &report);
    for (long index = 0; index < total; index += BLOCK) {
        int length = (int) ((total - index) < BLOCK ? (total - index) : BLOCK);
        report.sample = index + length;
        modem_connect_tones_rx(rx, samples + index, length);
    }
    modem_connect_tones_rx_free(rx);
    printf("{\"tone\": \"%s\", \"samples\": %ld, \"generated_samples\": %ld, "
           "\"spandsp_detected\": \"%s\", \"spandsp_detected_at_sample\": %ld}\n",
           kind->name, total, position - LEAD_SAMPLES,
           report.reported ? modem_connect_tone_to_str(report.tone) : "none", report.at);
    free(samples);
    return 0;
}
