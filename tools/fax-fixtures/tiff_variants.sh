#!/bin/sh
# Write the TIFF reader's third-party fixtures into $1 (crates/siphon-rtp-fax/tests/fixtures/tiff).
#
# Each is rows 1700 to 2199 of source.tif's first page, written by libtiff (through ImageMagick or
# Pillow) with one of the options the Class F reader takes, so the reader is tested against files it
# did not write:
#
#   mh-be.tif       Compression 3 one-dimensional (MH), big-endian, standard resolution (204 x 98)
#   mmr-lsb-cm.tif  Compression 4 (MMR), FillOrder 2, ResolutionUnit cm (80 x 77)
#   mr.tif          Compression 3 two-dimensional (MR, T4Options 5), one strip
#
# Runs on any machine with ImageMagick 7 and Pillow; checks each file decodes (in Pillow) to the
# source rows it was cut from before keeping it.
set -eu

out="$1"
here="$(cd "$(dirname "$0")" && pwd)"
source="$here/../../crates/siphon-rtp-fax/tests/fixtures/t38/source.tif"
crop="1728x500+0+1700"
common="-crop $crop +repage -type bilevel -define quantum:polarity=min-is-white"

mkdir -p "$out"
# shellcheck disable=SC2086 # $common is several options.
magick "$source[0]" $common -compress Fax -define tiff:endian=msb \
    -units PixelsPerInch -density 204x98 "$out/mh-be.tif"
# shellcheck disable=SC2086
magick "$source[0]" $common -compress Group4 -define tiff:fill-order=lsb \
    -units PixelsPerCentimeter -density 80x77 "$out/mmr-lsb-cm.tif"
# ImageMagick writes Compression 3 one-dimensional only; Pillow passes T4Options on to libtiff.
python3 -I - "$source" "$out/mr.tif" <<'EOF'
import sys
from PIL import Image
with Image.open(sys.argv[1]) as source:
    source.seek(0)
    crop = source.convert("1").crop((0, 1700, 1728, 2200))
    crop.save(sys.argv[2], compression="group3", dpi=(204, 196),
              tiffinfo={292: 5, 262: 0}, strip_size=1 << 24)
EOF
python3 -I - "$source" "$out"/*.tif <<'EOF'
import sys
from PIL import Image
with Image.open(sys.argv[1]) as source:
    source.seek(0)
    expected = source.convert("1").crop((0, 1700, 1728, 2200)).tobytes()
for path in sys.argv[2:]:
    with Image.open(path) as image:
        if image.convert("1").tobytes() != expected:
            raise SystemExit(f"{path}: not the source rows")
        if len(image.tag_v2[279]) != 1:
            raise SystemExit(f"{path}: more than one strip")
print("tiff variants written to", sys.argv[2].rsplit("/", 1)[0])
EOF
