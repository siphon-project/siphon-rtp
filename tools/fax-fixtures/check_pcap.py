"""Decode a fixture pcap with Wireshark and check it against the IFP log it was made from.

Fails unless tshark decodes every datagram as UDPTL/T.38 with nothing malformed and no expert
warning, in the same order, with the sequence numbers from the log. The ASN.1 variant is chosen
from T38FaxVersion: versions 0 and 1 use the 1998 syntax, 2 and later the 2002 syntax (T.38 Annex A).

With T30_TSV it also writes Wireshark's reading of every T.30 HDLC frame it reassembled: one row per
frame, in order, with the side that sent it, the sequence number of the IFP packet that completed it,
and the T.30 fields in T30_FIELDS. The siphon-rtp-fax tests parse the same frames from the IFP log
and must agree with this file field for field, so the T.30 frame parser is checked against an
implementation that does not share its code.

Usage: python3 -I check_pcap.py IFP_LOG PCAP T38_FAX_VERSION [T30_TSV]
"""

import subprocess
import sys

SIDES = {"192.0.2.10": "A", "198.51.100.20": "B"}
T30_FIELDS = [
    "t30.Control", "t30.FacsimileControl", "t30.pps.fcf2", "t30.fif.number",
    "t30.fif.rtif", "t30.fif.dsr", "t30.fif.dsr_dcs", "t30.fif.res", "t30.fif.tdcc",
    "t30.fif.rwc", "t30.fif.rw_dcs", "t30.fif.rlc", "t30.fif.rl_dcs", "t30.fif.msltcr",
    "t30.fif.mslt_dcs", "t30.fif.ecm", "t30.fif.fs_dcm", "t30.fif.t6", "t30.fif.r8x15",
    "t30.fif.mbrp", "t30.fif.ibrp", "t30.fif.nalet", "t30.fif.naleg",
    "t30.t4.frame_num", "t30.t4.page_count", "t30.t4.block_count", "t30.t4.frame_count",
    "t30.ppr.frame_count",
]


def tshark(pcap, version, *arguments):
    pre_corrigendum = "TRUE" if version < 2 else "FALSE"
    command = [
        "tshark", "-n", "-r", pcap,
        "-d", "udp.port==40000,t38", "-d", "udp.port==40002,t38",
        "-o", "t38.use_pre_corrigendum_asn1_specification:" + pre_corrigendum,
        *arguments,
    ]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def main():
    log_path, pcap, version = sys.argv[1], sys.argv[2], int(sys.argv[3])
    with open(log_path) as log:
        expected = [int(line.split()[2]) for line in log]

    problems = tshark(pcap, version, "-Y", "_ws.malformed || _ws.expert.severity >= warning")
    if problems.strip():
        sys.exit("tshark reports problems:\n" + problems[:4000])

    sequences = tshark(pcap, version, "-Y", "t38", "-T", "fields", "-e", "t38.seq_number").split()
    decoded = [int(value) for value in sequences]
    if decoded != expected:
        sys.exit(
            "tshark decoded %d T.38 datagrams, the log has %d (first difference at %s)"
            % (len(decoded), len(expected),
               next((i for i, (a, b) in enumerate(zip(decoded, expected)) if a != b), "the end"))
        )
    print("tshark: %d datagrams decoded cleanly" % len(decoded))

    if len(sys.argv) > 4:
        write_t30_frames(pcap, version, sys.argv[4])


def write_t30_frames(pcap, version, path):
    arguments = ["-Y", "t30", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
                 "-e", "ip.src", "-e", "t38.seq_number"]
    for field in T30_FIELDS:
        arguments += ["-e", field]
    seen = set()
    rows = 0
    with open(path, "w") as out:
        out.write("\t".join(["side", "sequence"] + T30_FIELDS) + "\n")
        for line in tshark(pcap, version, *arguments).splitlines():
            columns = line.split("\t")
            side, sequence = SIDES[columns[0]], columns[1]
            # A repeated datagram carries the same frame again: keep the first.
            if (side, sequence) in seen:
                continue
            seen.add((side, sequence))
            out.write("\t".join([side] + columns[1:]) + "\n")
            rows += 1
    print("tshark: %d T.30 frames exported" % rows)


if __name__ == "__main__":
    main()
