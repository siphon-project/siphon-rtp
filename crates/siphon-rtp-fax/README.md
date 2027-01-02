# siphon-rtp-fax

Pure-Rust Group 3 facsimile over IP for [siphon-rtp](https://github.com/siphon-project/siphon-rtp):
the ITU-T T.38 Internet Facsimile Protocol (IFP) packet codec, for both the 1998 and the 2002 ASN.1
syntax, the UDPTL transport of T.38 Annex A with redundancy recovery, and the ITU-T T.30 frames
T.38 carries: HDLC reassembly, signals, the DIS/DTC/DCS capability field, identifications and the
error correction mode frames. On top of them, the T.30 procedures of both terminals as sans-I/O
state machines, with and without error correction mode: the called terminal's for receiving and the
calling terminal's for sending. Both are also bound to a UDPTL stream as T.38 terminals: datagrams
in and out, what they send paced onto the wire at the rate a modem would send it, the calling one
asking for each page's data as it is about to go out.

The page data itself is coded and decoded here too: T.4 MH and MR and T.6 MMR, rows in and out,
with the copy quality a receiver answers a page with. And TIFF Class F both ways: received pages
written as a file (one strip per page, damaged lines repaired), and the pages of a file to send read
under a strict profile and coded the way the receiver allows.

Encoded with BASIC-ALIGNED PER (ITU-T X.691), as T.38 clause 7.1 specifies. Decoding borrows from
the datagram and allocates nothing. Dependency-light (only `thiserror`). Zero C.

## License

MIT
