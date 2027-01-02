"""Check a TIFF our writer produced against two third-party readers, Pillow and ImageMagick.

The fax crate's `tiff_fixtures` test writes `written.tif` from three received pages and keeps it
byte for byte; this script is the independent check of that file, run whenever it changes:

    page 1: MR as received without ECM (v2-no-ecm page 1), stored as it arrived
    page 2: MMR as received under ECM (v2-ecm page 2), stored as it arrived
    page 3: MH (v2-ecm-mh page 1) with damaged lines, stored repaired

Every page must be one strip, and Pillow (libtiff) and ImageMagick must decode it to the same rows:
pages 1 and 2 to source.tif's, page 3 to source page 1 except rows that repeat the row above, no
more of them than its BadFaxLines, with CleanFaxData 1 (regenerated).

Usage: python3 -I check_written.py WRITTEN.tif SOURCE.tif
"""

import subprocess
import sys

from PIL import Image

STRIP_BYTE_COUNTS = 279
ROWS_PER_STRIP = 278
BAD_FAX_LINES = 326
CLEAN_FAX_DATA = 327


def pillow_pages(path):
    """Each page as (rows packed 1 = black, MSB first; tags)."""
    pages = []
    with Image.open(path) as image:
        for index in range(image.n_frames):
            image.seek(index)
            bilevel = image.convert("1")
            width, height = bilevel.size
            stride = width // 8
            packed = bytes(octet ^ 0xFF for octet in bilevel.tobytes())
            rows = [packed[row * stride:(row + 1) * stride] for row in range(height)]
            pages.append((rows, dict(image.tag_v2)))
    return pages


def imagemagick_rows(path, index):
    """One page as ImageMagick decodes it, from its raw PBM (P4: 1 = black, MSB first)."""
    pbm = subprocess.run(
        ["magick", f"{path}[{index}]", "pbm:-"], check=True, capture_output=True
    ).stdout
    fields = []
    at = 0
    while len(fields) < 3:
        while pbm[at:at + 1].isspace():
            at += 1
        if pbm[at:at + 1] == b"#":
            at = pbm.index(b"\n", at)
            continue
        start = at
        while not pbm[at:at + 1].isspace():
            at += 1
        fields.append(pbm[start:at])
    if fields[0] != b"P4":
        raise SystemExit(f"page {index + 1}: ImageMagick did not write raw PBM")
    width, height = int(fields[1]), int(fields[2])
    data = pbm[at + 1:]
    stride = (width + 7) // 8
    return [data[row * stride:(row + 1) * stride] for row in range(height)]


def main(written, source):
    ours = pillow_pages(written)
    expected = [rows for rows, _ in pillow_pages(source)]
    if len(ours) != 3:
        raise SystemExit(f"{len(ours)} pages, expected 3")
    for index, (rows, tags) in enumerate(ours):
        page = index + 1
        if len(tags[STRIP_BYTE_COUNTS]) != 1 or tags[ROWS_PER_STRIP] != len(rows):
            raise SystemExit(f"page {page}: not one strip per page")
        if imagemagick_rows(written, index) != rows:
            raise SystemExit(f"page {page}: ImageMagick and Pillow disagree")
    for page in (1, 2):
        if ours[page - 1][0] != expected[page - 1]:
            raise SystemExit(f"page {page}: not the source rows")
        if ours[page - 1][1].get(CLEAN_FAX_DATA) != 0:
            raise SystemExit(f"page {page}: CleanFaxData is not 0")
    rows, tags = ours[2]
    if len(rows) != len(expected[0]):
        raise SystemExit("page 3: line count differs from the source page")
    differing = [row for row in range(len(rows)) if rows[row] != expected[0][row]]
    bad_lines = tags.get(BAD_FAX_LINES, 0)
    if not differing or len(differing) > bad_lines:
        raise SystemExit(f"page 3: {len(differing)} rows differ, BadFaxLines {bad_lines}")
    if any(row == 0 or rows[row] != rows[row - 1] for row in differing):
        raise SystemExit("page 3: a differing row is not the row above repeated")
    if tags.get(CLEAN_FAX_DATA) != 1:
        raise SystemExit("page 3: CleanFaxData is not 1 (regenerated)")
    print(f"ok: 3 pages, Pillow and ImageMagick agree; page 3 repaired {len(differing)} rows, "
          f"BadFaxLines {bad_lines}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])
