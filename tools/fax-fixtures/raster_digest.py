"""Write per-row digests of every page of a bilevel TIFF, as decoded by Pillow (libtiff underneath).

The fax crate's T.4/T.6 decoder tests compare their rasters against these digests, so the oracle
for "this stream decodes to that page" is a third-party decoder, not our own encoder.

A row is packed MSB first with 1 for black (the TIFF PhotometricInterpretation 0 / T.4 sense),
ImageWidth / 8 octets, and digested with FNV-1a 64. Output, one line per run of identical rows:

    page first-row last-row digest-hex

Usage: python3 -I raster_digest.py INPUT.tif OUTPUT.txt
"""

import sys

from PIL import Image

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3


def fnv1a64(data):
    digest = FNV_OFFSET
    for octet in data:
        digest ^= octet
        digest = (digest * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return digest


def main(source, output):
    lines = []
    with Image.open(source) as image:
        page = 0
        while True:
            try:
                image.seek(page)
            except EOFError:
                break
            bilevel = image.convert("1")
            width, height = bilevel.size
            if width % 8 != 0:
                raise SystemExit(f"page {page + 1}: width {width} is not a whole number of octets")
            # Pillow packs mode "1" with 1 for white; invert to 1 for black.
            packed = bytes(octet ^ 0xFF for octet in bilevel.tobytes())
            stride = width // 8
            digests = [fnv1a64(packed[row * stride:(row + 1) * stride]) for row in range(height)]
            first = 0
            for row in range(1, height + 1):
                if row == height or digests[row] != digests[first]:
                    lines.append(f"{page + 1} {first} {row - 1} {digests[first]:016x}\n")
                    first = row
            page += 1
    with open(output, "w", encoding="ascii") as handle:
        handle.writelines(lines)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])
