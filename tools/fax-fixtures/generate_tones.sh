#!/bin/sh
# Generate the fax connect-tone vectors into $1. Runs inside the fixture container (see run_tones.sh).
#
# Each vector is one of spandsp's modem connect tones after 200 ms of silence, as raw 8 kHz signed
# 16-bit little-endian PCM. manifest.json records the package versions, what spandsp's own detector
# hears in each file and where, and the SHA-256 of each file.
set -eu

out="$1"
lines="$(mktemp)"
trap 'rm -f "$lines"' EXIT

# name, milliseconds of tone: CNG for two cadences (T.30 4.2), the answer tones for longer than the
# 2.6 to 4.0 s CED lasts (T.30 4.1.1), so the generator, not the file, decides where each ends.
for case in "cng 7000" "ced 5000" "ans-pr 5000" "ansam 5000" "ansam-pr 5000"; do
    set -- $case
    connect_tones "$1" "$2" "$out/$1.pcm" >> "$lines"
done

python3 -I - "$out" "$lines" <<'PY'
import hashlib, json, subprocess, sys
out, lines = sys.argv[1], sys.argv[2]
cases = [json.loads(line) for line in open(lines)]
for case in cases:
    case["sha256"] = hashlib.sha256(open(f"{out}/{case['tone']}.pcm", "rb").read()).hexdigest()
    if case["spandsp_detected"] == "none":
        sys.exit(f"spandsp does not detect its own {case['tone']}")
version = subprocess.run(["dpkg-query", "-W", "-f=${Version}", "libspandsp-dev"],
                         capture_output=True, text=True, check=True).stdout
manifest = {"generator": "tools/fax-fixtures/connect_tones.c", "spandsp": version,
            "format": "raw PCM, 8000 Hz, signed 16-bit little-endian, mono", "cases": cases}
with open(f"{out}/manifest.json", "w") as handle:
    json.dump(manifest, handle, indent=2)
    handle.write("\n")
PY
