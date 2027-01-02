"""Write deterministic bilevel test pages as PBM (P4) files.

Two A4 pages at fine resolution (1728 x 2200 pixels at 204 x 196 dpi). The content is chosen to
exercise the T.4/T.6 coders rather than to look like a document: full-width bars (long runs), a
checkerboard (the shortest runs), diagonals (a changing element every line, which MR and MMR code
as vertical modes), blank bands (all-white lines) and a pseudo-random dot field from a fixed LCG
seed (arbitrary run lengths). No fonts, no external input, so the pages are byte-identical on every
run.

Usage: python3 -I gen_pages.py OUTPUT_DIRECTORY
"""

import os
import sys

WIDTH = 1728
HEIGHT = 2200


def lcg(seed):
    state = seed
    while True:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        yield state


def page(number):
    pixels = [[0] * WIDTH for _ in range(HEIGHT)]
    # Bars: 40-line black bands every 200 lines over the top half.
    for top in range(0, HEIGHT // 2, 200):
        for y in range(top, top + 40):
            pixels[y] = [1] * WIDTH
    # Checkerboard: 8x8 cells in a block, offset per page so the pages differ.
    for y in range(60, 400):
        for x in range(100, 900):
            if ((x // 8) + (y // 8) + number) % 2 == 0:
                pixels[y][x] = 1
    # Diagonals: lines at slope 1 and -1 in the lower half.
    for y in range(HEIGHT // 2, HEIGHT // 2 + 600):
        offset = y - HEIGHT // 2
        for x in (offset, WIDTH - 1 - offset, (offset * 2) % WIDTH):
            pixels[y][x] = 1
    # Pseudo-random dots: 1-in-7 density in a band, seeded per page.
    random = lcg(0x5EED + number)
    for y in range(1800, 2100):
        for x in range(0, WIDTH):
            if next(random) % 7 == 0:
                pixels[y][x] = 1
    return pixels


def write_pbm(path, pixels):
    with open(path, "wb") as out:
        out.write(b"P4\n%d %d\n" % (WIDTH, HEIGHT))
        for row in pixels:
            line = bytearray(WIDTH // 8)
            for x, bit in enumerate(row):
                if bit:
                    line[x // 8] |= 0x80 >> (x % 8)
            out.write(bytes(line))


def main():
    directory = sys.argv[1]
    os.makedirs(directory, exist_ok=True)
    for number in (1, 2):
        write_pbm(os.path.join(directory, "page%d.pbm" % number), page(number))


if __name__ == "__main__":
    main()
