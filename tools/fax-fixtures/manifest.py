"""Manifest writer and raster comparison for the fax fixtures.

    python3 -I manifest.py same-raster EXPECTED.pbm ACTUAL.pbm
        Exit non-zero unless the two PBM images have the same size and pixels.
    python3 -I manifest.py write CASE_DIRECTORY STATS_JSON NAME VERSION ECM COMPRESSIONS DEPTH LOSSES
        Write CASE_DIRECTORY/manifest.json: generator versions, case parameters (LOSSES is the
        --lose-fcd list, or - for none), the T.30 result of both sides, and the SHA-256 of every
        file in the case.
"""

import hashlib
import json
import os
import subprocess
import sys


def read_pbm(path):
    with open(path, "rb") as image:
        data = image.read()
    fields = []
    position = 0
    while len(fields) < 3:
        while data[position:position + 1].isspace():
            position += 1
        if data[position:position + 1] == b"#":
            position = data.index(b"\n", position) + 1
            continue
        start = position
        while not data[position:position + 1].isspace():
            position += 1
        fields.append(data[start:position])
    if fields[0] != b"P4":
        sys.exit("%s: not a raw PBM" % path)
    return int(fields[1]), int(fields[2]), data[position + 1:]


def same_raster(expected_path, actual_path):
    expected, actual = read_pbm(expected_path), read_pbm(actual_path)
    if expected[:2] != actual[:2]:
        sys.exit("raster size differs: expected %dx%d, received %dx%d" % (expected[:2] + actual[:2]))
    if expected[2] != actual[2]:
        sys.exit("raster pixels differ between %s and %s" % (expected_path, actual_path))


def package_version(name):
    return subprocess.run(
        ["dpkg-query", "-W", "-f", "${Version}", name], check=True, capture_output=True, text=True
    ).stdout


def write(directory, stats_path, name, version, ecm, compressions, depth, losses):
    with open(stats_path) as stats:
        session = json.load(stats)
    files = {}
    for entry in sorted(os.listdir(directory)):
        if entry == "manifest.json":
            continue
        with open(os.path.join(directory, entry), "rb") as content:
            files[entry] = hashlib.sha256(content.read()).hexdigest()
    manifest = {
        "case": name,
        "generator": {
            "image": "debian:trixie@sha256:"
                     "db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c",
            "libspandsp-dev": package_version("libspandsp-dev"),
            "libtiff-tools": package_version("libtiff-tools"),
            "tshark": package_version("tshark"),
        },
        "parameters": {
            "t38_fax_version": int(version),
            "rate_management": "transferredTCF",
            "ecm": ecm == "1",
            "receiver_compressions": compressions,
            "modems": "V.17, V.29, V.27ter",
            "udptl_redundancy_depth": int(depth),
            "lost_on_the_way": [] if losses == "-" else [
                {"ecm_frame": int(frame), "times": int(times)}
                for frame, times in (entry.split(":") for entry in losses.split(","))
            ],
            "caller": {"role": "sender", "ident": "0001", "address": "192.0.2.10:40000"},
            "answerer": {"role": "receiver", "ident": "0002", "address": "198.51.100.20:40002"},
            "tick_samples": 160,
        },
        "session": session,
        "received_matches_source": True,
        "files": files,
    }
    with open(os.path.join(directory, "manifest.json"), "w") as out:
        json.dump(manifest, out, indent=2)
        out.write("\n")


def main():
    if sys.argv[1] == "same-raster":
        same_raster(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "write":
        write(*sys.argv[2:10])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
