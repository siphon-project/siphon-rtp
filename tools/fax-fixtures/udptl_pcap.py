"""Wrap a t38_session IFP log in UDPTL datagrams and write them as a pcap.

The IFP packets come from spandsp; only the UDPTL framing (T.38 Annex A, ALIGNED PER) and the
Ethernet/IPv4/UDP headers are written here. generate.sh runs every pcap this produces through
Wireshark's T.38 dissector and fails on anything malformed, so this framing is checked by a third
party on every run.

Each UDPTL datagram carries its IFP packet as the primary and up to DEPTH earlier primaries of the
same direction as redundant secondaries, newest first (T.38 §9.1.4.1). DEPTH 0 gives the
t38UDPNoEC form.

Addresses are from the RFC 5737 documentation ranges: the caller (side A) is 192.0.2.10:40000, the
answerer (side B) 198.51.100.20:40002.

A packet the log marks as lost on the way (side "a") is written as A sent it: the pcap is a capture
next to each sender.

Usage: python3 -I udptl_pcap.py IFP_LOG DEPTH OUTPUT_PCAP
"""

import struct
import sys

ENDPOINTS = {
    "A": ((192, 0, 2, 10), 40000),
    "B": ((198, 51, 100, 20), 40002),
}
SAMPLE_RATE = 8000


def length_prefixed(data):
    # X.691 §11.9.3.6 / §11.9.3.7: unconstrained length determinant, unfragmented.
    length = len(data)
    if length < 128:
        return bytes([length]) + data
    if length < 16384:
        return struct.pack(">H", 0x8000 | length) + data
    raise ValueError("IFP packet too long for an unfragmented length")


def udptl(sequence, primary, secondaries):
    # seq-number (two octets), primary open type, CHOICE bit 0 (secondaries) padded to an octet,
    # count, then each secondary open type.
    out = struct.pack(">H", sequence) + length_prefixed(primary) + b"\x00"
    out += length_prefixed_count(len(secondaries))
    for secondary in secondaries:
        out += length_prefixed(secondary)
    return out


def length_prefixed_count(count):
    if count < 128:
        return bytes([count])
    return struct.pack(">H", 0x8000 | count)


def checksum(header):
    total = 0
    for index in range(0, len(header), 2):
        total += (header[index] << 8) | header[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def frame(source, destination, payload, identification):
    (source_ip, source_port), (destination_ip, destination_port) = source, destination
    udp = struct.pack(">HHHH", source_port, destination_port, 8 + len(payload), 0) + payload
    ip = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, 20 + len(udp), identification & 0xFFFF, 0x4000, 64, 17, 0,
        bytes(source_ip), bytes(destination_ip),
    )
    ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
    ethernet = b"\x02\x00\x00\x00\x00\x0a" + b"\x02\x00\x00\x00\x00\x0b" + b"\x08\x00"
    return ethernet + ip + udp


def main():
    log_path, depth, output = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    history = {"A": [], "B": []}
    last = {"A": None, "B": None}
    with open(log_path) as log, open(output, "wb") as pcap:
        # Classic pcap global header: magic, v2.4, UTC, accuracy, snaplen, Ethernet.
        pcap.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for identification, line in enumerate(log):
            samples, side, sequence, ifp_hex = line.split()
            side = side.upper()
            ifp = bytes.fromhex(ifp_hex)
            if last[side] is not None and last[side][0] == sequence:
                # A repeat of the previous packet: the identical datagram again.
                payload = last[side][1]
            else:
                secondaries = list(reversed(history[side][-depth:])) if depth else []
                history[side].append(ifp)
                payload = udptl(int(sequence), ifp, secondaries)
                last[side] = (sequence, payload)
            source = ENDPOINTS[side]
            destination = ENDPOINTS["B" if side == "A" else "A"]
            packet = frame(source, destination, payload, identification)
            microseconds = int(samples) * 1_000_000 // SAMPLE_RATE
            pcap.write(struct.pack(
                "<IIII", microseconds // 1_000_000, microseconds % 1_000_000, len(packet), len(packet)
            ))
            pcap.write(packet)


if __name__ == "__main__":
    main()
