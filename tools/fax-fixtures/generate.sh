#!/bin/sh
# Generate the T.38 fixture matrix into $1. Runs inside the fixture container (see run.sh).
#
# For every case: run one spandsp T.38 session (caller sends the two test pages, answerer
# receives), wrap its IFP log in UDPTL as a pcap, have Wireshark decode every datagram and export its
# reading of every T.30 frame, check the received pages match the source raster pixel for pixel, and
# write a manifest.
set -eu

out="$1"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 -I /fixtures/gen_pages.py "$work/pages"
rm -f "$out/source.tif"
append=""
for page in 1 2; do
    # -append adds a page to an existing file, so it is left off for the first page. The page goes in
    # on stdin: given a file name, pamtotiff records its (temporary) path as DocumentName.
    pamtotiff -g4 -miniswhite -msb2lsb -rowsperstrip=2200 \
        -xresolution=204 -yresolution=196 -resolutionunit=inch \
        $append -output="$out/source.tif" < "$work/pages/page$page.pbm"
    append="-append"
done

# case name, T38FaxVersion, ECM, receiver compressions (T30_SUPPORT_*: 0x02 MH, 0x04 MR, 0x08 MMR),
# ECM frames lost on the way to the receiver (FRAME:TIMES, see t38_session.c; - for none)
cases="
v0-ecm      0 1 0x0e -
v0-no-ecm   0 0 0x06 -
v2-ecm      2 1 0x0e -
v2-no-ecm   2 0 0x06 -
v2-ecm-mh   2 1 0x02 -
v2-ecm-ppr  2 1 0x0e 0:1,5:1,255:1
v2-ecm-ctc  2 1 0x0e 3:5
"

echo "$cases" | while read -r name version ecm compressions losses; do
    [ -n "$name" ] || continue
    dir="$out/$name"
    rm -rf "$dir"
    mkdir -p "$dir"
    echo "== $name"
    # spandsp stamps each received page with the wall-clock time (DateTime) and the host name
    # (HostComputer). The clock is frozen here and run.sh fixes the host name, so a rerun writes
    # byte-identical files. T.30 timing runs off the session's sample clock, not the wall clock.
    # Modems 0x07 = V.17, V.29 and V.27ter, so the session trains at the top rate (V.17 14400).
    lose=""
    [ "$losses" = "-" ] || lose="--lose-fcd $losses"
    # shellcheck disable=SC2086 # $lose is either empty or one option and its argument.
    faketime -f "2026-01-01 00:00:00" t38_session --version "$version" --ecm "$ecm" \
        --rx-compressions "$compressions" --modems 0x07 \
        --tx-file "$out/source.tif" --rx-file "$dir/received.tif" \
        --log "$dir/ifp.log" --stats "$work/$name-stats.json" $lose
    # Redundancy depth 2: each datagram also carries the two previous IFP packets. The pcap is only
    # our UDPTL framing around spandsp's packets, so it is checked here and not kept. It holds what
    # each side sent, lost packets included, as a capture next to the sender would.
    python3 -I /fixtures/udptl_pcap.py "$dir/ifp.log" 2 "$work/$name.pcap"
    python3 -I /fixtures/check_pcap.py "$dir/ifp.log" "$work/$name.pcap" "$version" \
        "$dir/t30-frames.tsv"
    tiffinfo "$dir/received.tif" > /dev/null
    tiffsplit "$dir/received.tif" "$work/$name-page-"
    index=1
    for split in "$work/$name-page-"*.tif; do
        tifftopnm "$split" 2> /dev/null > "$work/$name-received-$index.pbm"
        python3 -I /fixtures/manifest.py same-raster \
            "$work/pages/page$index.pbm" "$work/$name-received-$index.pbm"
        index=$((index + 1))
    done
    python3 -I /fixtures/manifest.py write "$dir" "$work/$name-stats.json" \
        "$name" "$version" "$ecm" "$compressions" 2 "$losses"
done

echo "fixtures written to $out"
