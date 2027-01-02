#!/bin/sh
# Build the fixture image and generate the fixtures into OUTPUT_DIRECTORY (default: the committed
# fixtures in crates/siphon-rtp-fax/tests/fixtures/t38).
# Needs docker; run it on a build host, not as part of the siphon-rtp build.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
default="$here/../../crates/siphon-rtp-fax/tests/fixtures/t38"
out="$(mkdir -p "${1:-$default}" && cd "${1:-$default}" && pwd)"

docker build -t siphon-rtp-fax-fixtures "$here"
docker run --rm --hostname fax-fixtures --user "$(id -u):$(id -g)" -v "$out:/out" siphon-rtp-fax-fixtures
