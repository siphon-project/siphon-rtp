#!/bin/sh
# Build the fixture image and generate the fax connect-tone vectors into OUTPUT_DIRECTORY (default:
# the committed vectors in crates/siphon-rtp-dsp/tests/vectors/fax-tones).
# Needs docker; run it on a build host, not as part of the siphon-rtp build.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
default="$here/../../crates/siphon-rtp-dsp/tests/vectors/fax-tones"
out="$(mkdir -p "${1:-$default}" && cd "${1:-$default}" && pwd)"

docker build -t siphon-rtp-fax-fixtures "$here"
docker run --rm --hostname fax-fixtures --user "$(id -u):$(id -g)" -v "$out:/out" \
    --entrypoint sh siphon-rtp-fax-fixtures /fixtures/generate_tones.sh /out
