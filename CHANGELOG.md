# Changelog

All notable changes to siphon-rtp are documented here. The format loosely follows
[Keep a Changelog](https://keepachangelog.com/), and the project follows
[Semantic Versioning](https://semver.org/). Versioning is one number across the whole
workspace, driven by the git tag (see [VERSIONING.md](VERSIONING.md)).

## [Unreleased]

### Fixed

- **An SDES-SRTP caller behind a NAT that runs ICE is heard on the SDES bridge, and answered.** The
  bridge drew its ingress gate on the signalled address whatever the leg ran, so on the default
  profile every datagram from the caller's real pair was dropped as an unsignalled source, and its
  replies went to the signalled address, which is nobody (RFC 8445 §7.3.1.3). An ICE leg of the SDES
  bridge (`Srtp`, `SrtpOfferer`, `SrtpTranscrypt`) now leaves admission to the datapath's layer-4
  gate, which takes only the pair a connectivity check validated, and sends only to that pair
  (§12.1.1), as the DTLS bridge does. With no pair validated the datagram is dropped, counted and
  logged once, never sent to the signalled address, and the bridge never latches an ICE endpoint to
  its media. A leg without ICE keeps the exact gate and the latch. Because the bridge now follows the
  pair, an SDES party of it moves to a later nomination on a frame its own key authenticates, ingress
  and egress together, instead of on the ICE rule with its replies left on the old pair. A call held
  in the decoding actor keeps following the pair, and the flows a release rebuilds do too. An HA
  restore of a call that ran ICE, and a re-answer that takes ICE off a leg, no longer leave an open
  source gate on an endpoint nothing gates: the flow is gated on the signalled address until ICE
  runs again. On the XDP backend a later nomination is still followed without proof.

- **`join_leg` joins a host whose kept leg keeps a separate RTCP port.** A desk phone or trunk caller
  without `a=rtcp-mux` was refused `join-leg-rtcp-not-muxed` even as the host, so no browser could be
  joined to it. The relay now carries the host's RTCP port both ways (RFC 3550 section 7.1): its
  reports go to the browser as SRTCP under the relay's own sender SSRC (section 6.4.1), the browser's
  go to the host's RTCP port rather than its RTP port. The refusal stays for the lender only (RFC 8834
  section 5.1.1). An unjoin parks the port. An ICE selection of a leg a companion RTCP relay sends to
  now moves that relay too.
  The port is gated by the host's RTP: RTCP is admitted only from the IP the RTP has locked to under
  an open gate (a symmetric or ICE host no longer takes a stranger's datagram on the port), a plain
  host is heard before its port is learned only on the SSRC its RTP latched on and after it only from
  the learned address (SRTCP authentication for a keyed host, RFC 4961), never for an `asymmetric`
  host, and the port is learned again if the RTP latch follows a rebind to another address (the IP or
  only the port). A hold never aims it at `0.0.0.0`, a re-offer that moves only the RTCP address or
  drops the port for `a=rtcp-mux` is refused `join-leg-address-changed`, and a DTLS host with a
  separate RTCP port is refused `join-leg-dtls-rtcp-not-muxed`. A failed join gives a kernel-relayed
  two-party host its RTCP rules back; a bridged two-leg host is stopped and the failure names it.
- **A companion RTCP relay carries RTCP only.** A datagram that is not RTCP (RFC 5761 section 4) on
  the RTCP port of a party is dropped and counted, where it was sealed under the other leg's key as
  RTP, and a source that fails the gates is refused before that, so it no longer counts as a sign of
  life. This also applies to calls that are not joined: the capture-owned relays drop non-RTCP too,
  the RTCP of a symmetric SrtpMedia or held-DTLS party is dropped until its RTP has locked, the plain
  peer of a held or released secure party is heard on its own SSRC and then only from the learned
  port, and the DTLS offerer's plain RTCP port drops non-RTCP.
- **`answer` takes the peer's answer to the audio offer `fax_t38_cancel` hands back.** After a peer
  accepted the engine's T.38 offer without an image stream, its audio was at port 0, and the
  controller had no verb for the answer to the audio re-offer: `answer` on a single-leg call was
  refused. The engine went on sending to the old port and refused the re-enabled stream by its new
  SSRC. Now that answer moves the call's audio in place on its own ports: the engine sends to the
  answered address, gates and latches there afresh, and bars the transport the peer left. The cancel's
  offer lists only the format the call runs on, with its telephone-event and comfort noise, so the
  answer cannot pick a codec the pipeline does not decode. An SDES leg takes a new key of the
  caller's; a DTLS leg keeps its association in place. `fax_t38_cancel` is refused `fax-not-answered`
  while the engine's own `offer_local` is still unanswered. New refusals: `fax-audio-refused`,
  `fax-audio-codec`, `fax-audio-transport`, `fax-audio-ice`, `fax-audio-undelivered`,
  `fax-audio-no-offer`.

## [1.16.0] — 2027-01-02

### Added

- **`siphon-rtp-fax`: a T.38 IFP and UDPTL codec, the first piece of fax termination.** A new
  workspace crate with the ITU-T T.38 Annex A IFP packet codec, for both the 1998 syntax (versions 0
  and 1) and the 2002 syntax (versions 2 and later), which differ in one extension bit on every data
  field and so misdecode each other silently. Encoding is BASIC-ALIGNED PER as T.38 clause 7.1
  specifies. The UDPTL transport delivers IFP packets in sequence order and recovers lost ones from
  redundant secondaries; its sender repeats recent primaries within the peer's `T38FaxMaxDatagram`.
  Parity FEC datagrams are decoded but not used for recovery: Annex C contradicts itself on the FEC
  length and span, and an answerer that lacks a mode it is offered answers a different one, so
  sessions run on redundancy. Decoding borrows from the datagram and never allocates; both decoders
  are fuzzed and their vectors were checked with Wireshark's T.38 dissector. Nothing in the engine
  uses the crate yet.
- **`siphon-rtp-fax`: T.30 frames, and reference fax sessions to test against.** HDLC frames are
  reassembled from the IFP data fields that carry them (T.38 Table 5), and parsed into the T.30
  signal, the DIS/DTC/DCS capability field of Table 2 (with a builder for our own), the 20-digit
  identifications and the error correction mode frames (FCD, PPS, EOR, PPR, CTC). Bit order is the
  trap here: T.38 puts the first transmitted bit in the most significant bit of an octet, so signals
  and capability bits read as T.30 writes them while numbers and characters, sent least significant
  bit first, arrive bit-reversed. `tools/fax-fixtures` generates complete fax calls between two
  spandsp T.38 terminals in a container (spandsp is never linked or depended on); the committed
  sessions cover T.38 versions 0 and 2 with and without ECM, and every one of their T.30 frames
  parses here exactly as Wireshark's T.30 dissector reads it.
- **`siphon-rtp-fax`: the T.30 receiver, without ECM.** A sans-I/O state machine for the called
  terminal: it answers with CED, offers its capabilities in DIS (repeated every T4 until T1), checks
  the DCS against them, judges the training check, takes page data and answers each post-message
  command with MCF, RTP or RTN from the page quality its caller reports, and ends on DCN. Timers run
  off the caller's clock. Replayed against the sending half of the reference sessions, it answers
  frame for frame as spandsp's receiver did. Identifications now go on the wire with the number's
  last digit first and the padding after it, as spandsp and Wireshark expect.
- **`siphon-rtp-fax`: error correction mode on the receiving side.** The receiver offers ECM and
  T.6 in its DIS and takes a page as blocks of FCD frames, asking for missing frames again with PPR
  until each block is whole, answering CTC with CTR and EOR with ERR, and handing every finished
  block to its caller (T.30 Annex A). Blocks land in one buffer allocated per session, so receiving
  a frame never allocates. A PPS after a retransmission counts the frames sent again, not the block
  (A.2.3), so the block's size is taken from its first PPS. `Negotiated` now says which coding the
  DCS chose (MH, MR or MMR) and the ECM frame size. The fixture generator can lose chosen ECM frames
  on the way to the receiver, and two new spandsp sessions (one PPR; four PPRs then CTC) are
  replayed against the receiver, which answers each with spandsp's PPR maps octet for octet and
  ends with the same document as the clean session. The HDLC assembler marks a frame bad when
  packets went missing under it, and the fixture clock is now frozen so regenerated TIFFs are
  byte-identical.
- **`siphon-rtp-fax`: the receiving terminal over T.38.** `ReceivingTerminal` binds the T.30
  receiver to a UDPTL stream, sans-I/O: datagrams in, page data out through one callback (non-ECM
  data as it arrives, ECM blocks once confirmed), and its own datagrams written into a caller-owned
  buffer when they are due. What it sends is paced as a modem would put it on the line, because
  the far end is usually a gateway turning packets back into V.21 at 300 bit/s: one second of
  preamble, then one HDLC octet per packet, every indicator and signal end sent three times under
  one sequence number. A sequence gap UDPTL redundancy could not fill marks the frame in progress
  bad. T.30 timers that run from the end of our signal (T2, T4) now start when its last packet
  goes out, not when it was queued, or a 1.6 s DIS would eat half of T4. The reference sessions
  replayed as UDPTL datagrams get spandsp's answers octet for octet, each burst within 150 ms of
  spandsp's, including a mid-frame loss that must end in a PPR for that frame alone, and
  Wireshark's T.38 dissector reads every datagram we send.
- **`siphon-rtp-fax`: the T.30 transmitter, without ECM.** The sending side of the procedure as a
  sans-I/O state machine: CNG until the receiver's DIS, then TSI and a DCS that picks the fastest
  rate both terminals have, fine resolution and MR coding only where the receiver has them, and a
  minimum scan line time resolved against the chosen resolution (Table 2's "half that at fine"
  codes have no DCS equivalent). It trains, sends each page, and acts on the verdict: MCF moves on,
  RTP trains again first, RTN trains one rate slower and sends the page again, PIP and PIN go back
  to phase B as T.30 says to without an operator, FTT falls back one rate at a time. A command goes
  out three times without a response before DCN. The response timer starts when the caller
  reports the command gone, because DCS with its training check outlasts T4 on the wire. Every
  frame carries the X bit, set by the terminal that received the DIS. Replayed against the
  receiving half of the reference sessions, it sends what spandsp's sender sent, octet for octet.
  A received DCS whose minimum scan line time uses one of those DIS-only codes is now refused.
- **`siphon-rtp-fax`: ECM transmit.** The transmitter selects error correction mode when the
  receiver offers it, MMR coding when both have it (T.6 only runs with ECM), and 64-octet frames
  when the receiver prefers them. Each page goes out in blocks of up to 256 FCD frames, cut from the
  caller's page data into one buffer allocated up front, so a block and its retransmissions never
  allocate. A PPR gets the frames it asks for and a PPS that counts them. The fourth PPR for a block
  gets CTC while the retransmissions still make progress, one rate slower (the same call as on
  RTN; spandsp keeps the rate), with long training after CTR; once they stop making progress it
  gets EOR, and the page goes on without the missing frames. RNR gets RR until the receiver is
  ready or T5 runs out. Replayed against the receiving half of the five ECM reference sessions,
  including the PPR and CTC ones, it sends every partial page and PPS that spandsp's sender sent,
  octet for octet; the only difference is the CTC rate. Run against our own receiver with frames
  lost on the way, the document arrives through PPR, CTC and EOR.
- **`siphon-rtp-fax`: the sending terminal over T.38.** `SendingTerminal` binds the T.30
  transmitter to a UDPTL stream, the way `ReceivingTerminal` binds the receiver. Pages are asked
  for when they are about to go out, since how they must be coded is known only after the DIS, and
  kept for an RTN resend and for every ECM block. The link now puts high-speed signals on the wire
  too: CNG until the next signal, the training check as 1.5 s of zeros after a long training, pages
  after a short one (V.17's resync train, except for TCF and the first partial page after CTC),
  ECM frames as HDLC at the image rate, each after its modem's training time (Table 3/V.17,
  Table 5/V.29, Table 3/V.27 ter) and paced at the line rate in 30 ms packets cut to fit the peer's
  `T38FaxMaxDatagram`. Our own signals keep 75 ms apart where the modulation changes, our first
  high-speed signal waits 75 ms after the receiver's V.21 (T.30 §5.3), and a high-speed signal ends
  for the T.30 timers when its last octets have, not when its last packet left. This adds the
  75 ms after CED to the receiving terminal that T.30 §4.1.1 asks for. Replayed in closed loop
  against the receiving half of all seven reference sessions, it sends what spandsp's sender sent:
  the same frames octet for octet, the same trainings, the same page data in packets of the same
  size at the same rates, never slower than spandsp; only the training check is 1.5 s against
  spandsp's 1.62 (both within T.30's ± 10%) and the CTC rate differs as before. Wireshark's T.38
  dissector reads every datagram it sends, and against our receiving terminal the document
  arrives through datagram loss, with and without UDPTL redundancy.
- **`siphon-rtp-fax`: T.4 and T.6 page coding.** `PageDecoder` turns MH and MR (T.4) and MMR (T.6)
  page data into rows as it arrives, in any pieces, and `PageEncoder` codes rows back into any of
  the three, with K = 2 or 4 for MR, fill to the receiver's minimum scan line time without ECM,
  and RTC or EOFB. Without ECM a line that does not decode is counted bad, the row above stands in
  for it and decoding picks up at the next EOL (in MR, lines coded against it are bad too until the
  next 1D line); `copy_quality` turns the counts into MCF, RTP or RTN, with the thresholds and
  their reasoning next to it. Under ECM a coding error fails the page. Checked against independent
  coders of the same two pages: libtiff's MMR and spandsp's MR, MMR and MH all decode to the rows
  Pillow reads from libtiff's file, and the encoder codes those rows as each of them did, bit for
  bit apart from fill (spandsp's MR page with no fill due, fill and all). A damaged line costs
  that line alone. Fuzzed, including a differential check that whatever rows the decoder hands
  out the encoder codes back to the same rows, and no allocation per page once warm.
- **`siphon-rtp-fax`: TIFF Class F.** `TiffWriter` writes received pages into a file one strip per
  page (`RowsPerStrip` = `ImageLength`), MH and MR as `Compression` 3 with `T4Options`, MMR as
  `Compression` 4, with `PageNumber` and the fax quality fields. `PageCollector` puts a received
  page together as it arrives: its copy quality, and the data to store, which is the data as
  received unless lines were bad, in which case the repaired rows are coded again so that every
  strip decodes cleanly (`BadFaxLines` and `ConsecutiveBadFaxLines` still record the reception,
  `CleanFaxData` 1). `Document` reads a file to send under a strict profile (1728 wide, 204 x 98 or
  196 dpi or the metric equivalent, MH, MR or MMR, one strip per page, either byte order, either
  `FillOrder`) and refuses anything else with the reason; it bounds every offset and caps the page
  count. `PagePreparer` decodes a page and codes it the way the DCS settled on, every second line
  for a receiver without fine. Checked against files libtiff and spandsp wrote (each page sent
  decodes to the rows Pillow reads) and with Pillow and ImageMagick reading a file our writer wrote,
  which the tests then hold the writer to byte for byte. Fuzzed (`tiff_fuzz`), and no allocation per
  page once warm.
- **`siphon-rtp-fax`: a rate cap and a clean stop for both terminals.** `max_bit_rate` on the
  receiver and transmitter configuration caps the rate (2400 bit/s at least). The transmitter never
  selects a faster rate; the receiver offers the smallest modem class in its DIS that reaches the cap
  and answers a training check above it with FTT, so the transmitter steps down (a DIS names modems,
  not rates). `stop` ends a session from either side: what has not gone out is dropped, a signal on
  the line ends with `no-signal`, DCN follows, and the session fails as `Stopped`. `FailReason` gains
  a stable `code()` and a `Display` with its detail, and both terminals expose `negotiated()`.
- **Fax reception over T.38: `fax_receive` and `fax_stop`.** `fax_receive` arms a single-leg call
  the engine answered as a fax receiver and returns a `fax_id`. The peer's switch to T.38 (an
  image-only re-offer, delivered as another `answer_local`, or a `reoffer` from the call's party) then
  keeps the call instead of replacing it: the audio stops, one image endpoint is bound, the answer
  states the engine's own T.38 parameters by the offer/answer rules of T.38 Annex D, and the engine's
  T.30 receiver runs on the stream behind the same source gate and learn-once latch as the T.38
  relay. Pages go into a TIFF Class F file, written at the end to `<path>.partial`, synced and
  renamed, so `fax_completed` only ever names a whole file; a failed fax keeps its whole pages and
  names them in `fax_failed`. Events `fax_transport_changed`, `fax_page`, `fax_completed` and
  `fax_failed`, each carrying the `sip_call_id` given to `fax_receive` (else the call's own) so a
  controller files them under its dialog; `query` reports an armed or running fax; prompts and recordings end with reason `fax`
  when a fax is armed, and verbs that would talk over it or move its media are refused
  `fax-active`. Refusals are `<verb>: fax-<token>: ...`. An image-only re-offer on a call with no
  fax armed is refused `fax-not-armed` rather than failing to parse. Proto: new commands, events,
  `CmdResult::Ok` fields `fax_id` and `fax`, and the `fax` reason on `PlayEndReason` and
  `RecordingEndReason`. Fax state is not checkpointed for HA. Tested end to end against a live T.38
  sender over the loopback datapath; Pillow and ImageMagick read the files the engine wrote back to
  the rows sent.
- **Fax transmission over T.38: `fax_send`.** Arms an answered single-leg call (`answer_local`, or
  `offer_local` once answered) as the fax sender, from a TIFF Class F file read and checked at the
  verb (`fax-bad-tiff`, `fax-bad-path`). The same switch to T.38 starts the engine's T.30
  transmitter; each page is coded for the receiver's DCS off the reactor, the first one as soon as
  the DCS goes out so it is ready before the training check ends, with fine pages reduced to
  standard for a receiver without fine. `fax_page` follows the receiver's answer to each page,
  `fax_completed` its confirmation of the last one. Both terminals now share one source gate, actor
  and registry. Tested end to end against a live T.38 receiver whose decoded rows match the file.
- **An armed `fax_send` calls with CNG.** Until the far end switches to T.38, the engine plays the
  calling tone toward it on the audio (T.30 §4.2: 1100 Hz, on 0.5 s, off 3 s), so a gateway that
  listens for it re-offers T.38, which is how an outbound fax call gets switched. CNG ends at the
  switch, at `fax_stop` or with the call, and is never reported as a `play_finished`. While a fax
  is armed, `stop_media` and `set_play_gain` are refused `fax-active` as well.
- **`fax_detection` reports a fax machine on the audio.** A profile flag for calls the engine
  terminates: the far party's decoded audio is checked for CNG (T.30 §4.2, 1100 Hz) and CED or
  ANSam (T.30 §4.1.1, 2100 Hz), each reported once as `fax_detected`, also while a prompt plays or
  the call is recorded. The detector in `siphon-rtp-dsp` is tested against tones generated by
  spandsp (committed, with the generator in `tools/fax-fixtures`), clean and at 20 dB SNR, and
  stays silent on speech. Refused on relayed calls and `ws_uri` takeovers.
- **The engine can offer the switch to T.38 itself.** `fax_t38_offer` on an armed call returns
  the re-INVITE offer (the audio kept at port 0 per RFC 3264 §8.2, then `m=image … udptl t38`
  with the engine's T.38 parameters), `fax_t38_answer` takes the peer's answer and starts the
  terminal the same way a peer's own switch does, and `fax_t38_cancel` withdraws a refused offer
  and hands back the call's audio as an offer. `node_info` lists `fax_t38`.

### Fixed

- **A browser that moves its media to a later nomination is followed, by proof its leg can give.**
  A peer that nominates another pair after completion (browsers do, on a network change or a second
  interface) used to keep sending into a path the engine no longer accepted. On the loopback backend
  the media path now moves, full agent or ice-lite: a plain RTP leg on the peer's media, continuing
  a stream the path already carried (its SSRC, and a sequence at most 3000 ahead of the last), from
  any candidate (a NAT rebind's peer-reflexive one included); a plain leg whose path has carried no
  stream yet has nothing to continue and follows the hardened ice-lite rule below instead;
  a leg the engine keys (SDES or DTLS-SRTP in its media path or in a single-leg call it answers or
  offers itself, or a DTLS party of a crypto bridge) only on a packet its key authenticates, checked
  read-only so a replay of what the old path received never moves it. On either, the nominating check
  alone moves nothing. Every other leg (SRTP relayed end to end, an SDES or plain party of a crypto
  bridge, a seat, a takeover, a data-only association, a joined or lent leg) and a keyed leg before
  its first key follow the ice-lite rule they had, hardened: a fresh nominating check of equal or
  higher priority moves the path at once, at most once per 5 s hold-down, a lower one is counted.
  A replayed or retransmitted check never moves or proposes anything: each ICE session remembers its
  last 2048 nominating checks (16 KiB), shared by every endpoint with the session's credentials,
  and once it has forgotten one, a leg on the rule refuses every later nomination until an ICE
  restart. That is about 85 minutes of one browser's checks, but a session's RTP and RTCP endpoints,
  or two legs offered with one credential set, fill it two to four times faster (about 21 to 42
  minutes). A session restored from an HA snapshot starts in that fail-closed state; the nominating
  checks the engine answered before the answer are entered into the memory instead (up to 256 per
  endpoint, fail-closed past that, which leaves a browser caller's leg of such a call without a path
  until an ICE restart); clearing and reinstalling the same credentials keeps the memory.
  A replayed check no longer selects an endpoint of the session that was not nominated yet, and on a
  fail-closed session no check on the wire does. Under `--ice-full` those rule legs, and keyed legs before
  their first key, never follow a later nomination, as in 1.15.0. A DTLS caller that switches pair
  before its handshake now keys on the new pair instead of having its flights refused. A proposal the
  agent takes back is withdrawn, and a move the agent no longer stands behind puts the path back on
  its selection, keeping the move's hold-down. A DTLS-SRTP call on both legs that is held in the
  media actor now follows a later nomination too; the actor kept sending to the pair selected when the
  call was held. The SDES bridge's replies do not follow a move yet. The XDP backend still follows any
  equal-or-higher nomination on every leg, with no replay memory or hold-down.
  `ice_move_refusals_total` and `ice_move_probes_capped_total` count what was not followed, and
  `ice_sessions_fail_closed_total` the sessions that forgot a check.

## [1.15.0] — 2026-12-31

### Added

- **`join_leg` joins a DTLS host with a DTLS lender.** A browser's call (single-leg `answer_local` or
  `offer_local`, or the kept leg of a relayed call) can now be the host of a join as well as the
  lender, so two browsers talk through one relay, transcoding between their codecs, with neither
  association touched: no handshake and no re-key (the SRTP replay window and rollover continue),
  each call keeps its own fingerprint, `a=setup`, `a=tls-id`, ICE credentials and source gate, and
  its reply latch (a host that ran on a crypto bridge restarts its latch inside the bridge flow's
  unchanged accepted source). Each flow is pointed at the relay as its own party and back at its own
  call, keyed, at an unjoin, a delete, a reap or a failed join, and the relay opens only once both
  keys have landed. Every handshake the join depends on (the lender's, the host's kept leg and, for
  a host bridged between two associations, the leg it releases) must key within one shared 5 s
  budget, and whatever the host's take-over could refuse for after the lender was taken (a released
  leg not yet keyed, a leg with no peer address) is decided before the commit:
  `join-leg-dtls-pending`, nothing changed. A `reoffer` of a DTLS host restates its association, and
  one that changes it is refused `join-leg-dtls-changed`. Everything a join carries (recordings,
  DTMF blocks, tees, subscriptions, interceptions, captures, holds) works on this shape. The
  `join-leg-dtls-both` refusal is gone; a plain or SDES lender is still refused
  `join-leg-lender-not-dtls`. A relayed host whose kept leg ran on a DTLS bridge now takes its key
  out of the bridge flow for the relay.

### Fixed

- **The full ICE agent checks a pair the peer nominates after completion, and refuses what it must.**
  A completed `--ice-full` agent answered a later nomination but started no check of the pair, so it
  could never confirm it. It now runs the fresh check RFC 8445 §7.3.1.4 asks for (cancelling and
  requeueing a check in progress, and re-sending its own nomination on the same pair if that is
  what was cancelled), drops its triggered queue and in-flight checks at selection (§8.1.2), learns at most 16
  peer-reflexive remotes, and refuses a replayed nomination (the last 256 transaction IDs, about ten
  minutes of a browser's consent checks). A later nomination of a pair built from a signalled
  candidate is reported as a proposed move, withdrawn if the peer takes it back; the media path does
  not follow it yet.
- **Two crossed `join_leg`s of the same calls no longer both answer `join-leg-busy`.** The join
  that lost the claim settled the calls itself on the way out, and the hold it took for that could
  be seen by the winning join's last check, which then gave way too, so neither join was made. The
  losing join now leaves the calls to the winner and holds nothing.

## [1.14.0] — 2026-12-31

### Added

- **A join carries decoded recordings and DTMF blocks.** A decoded recording (`wav` or `ogg_opus`) of a
  single-leg call (the lender, or a host with one leg) goes on into the same file across `join_leg`
  and `unjoin_leg`, each party staying on its own channel, and a `block_dtmf` goes with its call into
  the relay and back. `start_recording` (decoded), `stop_recording`, `block_dtmf` and `unblock_dtmf`
  are answered on a joined call, on the host's relay, instead of `call-joined`. A failed or refused
  join leaves the file and the block as they were. A recording on a secure bridge and a pcap recording stay
  refused `join-leg-attachment` (`call-joined` while joined).
- **A join carries WebSocket tees, SIPREC subscriptions and a two-party host's recording.** A tee
  (`attach_ws_tee`) goes on over the same connection across `join_leg`, `unjoin_leg` and a failed or
  refused join, on the host and on the lender, with no reconnect and no second `start` frame. A
  subscription's raw ingress copy goes on to the same recorder. `attach_ws_tee`, `detach_ws_tee`,
  `subscribe_request`, `subscribe_answer` and `unsubscribe` are answered on a joined call, on the
  host's relay, instead of `call-joined`. A two-party host's recording and tee keep the kept leg on
  its channel; the other channel carries the lender while joined and is silent after the unjoin, and
  the released leg's subscription stream stops. A `subscribe_request` naming the leg a join
  released is refused. A WebSocket bridge or split, a tee on a secure bridge and a multi-source tee
  stay refused.
- **A join carries pcap captures; `join_leg` is advertised.** A running capture (`start_capture`, the
  offer's `capture` flag) of either call goes on into the same file across `join_leg`, `unjoin_leg`
  and a failed or refused join: the relay is built with each call's taps on its own party, so a file
  holds only its own leg's packets (accepted ingress after the gate and decryption, and what is sent
  the party before SRTP), before, during and after the join. `start_capture` and `stop_capture` are
  answered on a joined call, a stop ends exactly that call's file, and a two-party host's capture
  follows the leg the join keeps, whose file takes the engine's own packets toward it after the
  unjoin, while the released leg's file is finalized at the join as if that leg's call had ended
  (`pcap_finalized` `call_deleted`), so it holds no writer or hold and blocks no later capture. `start_capture`
  is also accepted on a call a join collapsed to one leg. A two-party host with a capture is restored
  by a failed join, its capture on the actor that takes it back. A capture on a secure bridge refuses the join
  (`join-leg-attachment`). `node_info` now lists the `join_leg` feature.
- **`reoffer` on a joined call.** The host's and the lender's `reoffer` are answered as that call's own
  (own `o=` with the version raised, own ICE credentials, the lender's DTLS fingerprint, setup and
  `a=tls-id` of its keyed association, the negotiated codec alone, the complement of an offered
  direction) and leave the join standing, with no new handshake. A hold or direction change of one
  party stops the egress toward that party only (RFC 3264 section 6.1). An ICE restart of the lent
  leg moves the relay to the new validated pair alone; an SDES host's rekey is taken in place. A
  re-offer that changes the codec, adds text or image, or asks the lent leg for a new association is
  refused by name (`join-leg-codec-changed`, `join-leg-media-kinds`, `join-leg-dtls-changed`,
  `join-leg-address-changed`, `join-leg-keying-changed`) with both calls and the relay untouched, an
  added video section is declined, and `answer_local` stays `call-joined`. A re-offer holds both calls
  while it runs, so an unjoin waits for it; a delete that outlasts the wait ends the join and the
  re-offer answers `join-leg-ended` having written nothing.

### Fixed

- **`reoffer` of a call the engine answered itself.** A browser on DTLS-SRTP that re-offered a
  call with no far leg (`answer_local`) was shown its own certificate fingerprint and `a=setup`
  again instead of the engine's, and its offered direction echoed back. The answer now restates the
  engine's fingerprint and the `a=setup` of the role the association runs, so the association and
  its keys are kept (RFC 8842 section 5.5, RFC 5763 section 5), answers the complement of the
  offered direction (RFC 3264 section 6.1) and leaves a declined video section bare. A re-offer
  that would need another association (another fingerprint, swapped roles, or plain RTP or SDES on
  the DTLS leg) is refused `reoffer-dtls-changed` before anything is written. A hold (`sendonly`,
  `inactive`, or a zero address on a leg without ICE) now also stops the egress toward the caller
  and the unhold resumes it; before, only the first answer applied the direction to the media
  pipeline. A pipeline that cannot take the direction fails the verb `reoffer-gate-undelivered`, and
  a re-offer refused after its direction was recorded puts the direction back.

- **A prompt or DTMF burst no longer cuts the other party out of recordings, forks and detectors.**
  While `play_media` or `play_dtmf` played toward a party, the ingress that would have been
  transcoded to it was dropped before the decode, so a decoded recording, the forks, a decoded
  WebSocket tee, record-tone detection and the echo canceller saw nothing for the prompt's length. The
  decode and everything fed from it now run as usual; only the transcoded transmit toward the party
  is withheld, as before, and the transcode resumes right after the prompt. The egress timestamp
  stays on the stream's clock across the injection, and a DTMF burst no longer counts its own length
  twice.

## [1.13.0] — 2026-12-29

### Added

- **`join_leg` / `unjoin_leg`: a browser's leg joins another call's relay in place.** The lender is a
  single-leg call (`answer_local` / `offer_local`) with a keyed DTLS-SRTP leg; the host is a plain RTP
  or SDES call, single-leg or relayed (for a two-leg host `from_tag` names the leg that stays, and the
  other is released only once the join is in). No SDP, no new handshake (RFC 8842 section 5.5): the
  browser's association, replay window, ICE pair, source gate and reply latch carry into the relay,
  so nothing is derived again from the signalled address and a stranger is still dropped. The relay
  transcodes between the two codecs and starts a fresh SSRC toward each party after an RTCP `BYE`.
  Lawful interception on either call follows its leg and is never refused. While joined the calls
  report `joined` and `lent` and answer `call-joined` to the verbs that would rebuild their media
  (`answer_local` and `reoffer` included). Refusals are named `join-leg-*` and leave both calls as they
  were. `unjoin_leg`, a delete or a reap of either call ends the join (`join_ended` with `unjoined`,
  `peer_deleted`, `peer_media_timeout` or `error`) and puts the survivor back on its own pipeline. Not
  carried yet: both legs DTLS, and a pcap, tee, SIPREC, DTMF block or decoded recording on either call
  (refused by name). A joined or lent call is not checkpointed.
  A warrant whose target is the leg a two-leg host's join releases ends there with `x3_ended` reason
  `target_left` (new), so the browser's audio is never attributed to the departed target; a warrant
  on the kept leg keeps its directions, and `attach_x3` / `detach_x3` work while the calls are joined.
  A call that ends while the join moves, a failed handover and a join whose end cannot restore a call
  are answered by name, and the commit window is closed to verbs (`call-joined`, retry).
  A warrant on the released leg ends only once the join is recorded, so a failed join ends nothing;
  an attach naming the released leg of a collapsed two-leg host is refused `x3-target-not-on-call`.
  A bot verb working on a call (tee, takeover, anchor, split, multi source) makes a join over it
  `join-leg-busy`, and a joined call refuses the verb. An intercepted kernel host is restored by a
  failed join with its warrant intact.
  A source named by `add_recording_source`, a multi-source recording or a multi-source tee is held
  against a join like the call the verb addresses, and refused `call-joined` when joined. Every hold
  and release of a call's pipeline is refused or left alone while a join owns it. After an unjoin a
  collapsed host still maps `attach_x3` `target_leg` onto the leg that stayed. A refused join no
  longer releases the recording sources first.
  Every verb that addresses a call holds the join guard from the dispatcher to its end, so a join
  and an answer, re-offer or offer never overlap (`join-leg-busy` / `call-joined`), and a call the
  join reports stopped is left as the reply says.

### Fixed

- **A decoded recording no longer loses audio when its file writer lags.** The recording's frame
  queue was the 16-frame (320 ms) queue sized for a socket tee, where late audio is worthless; a
  writer held up by a disk stall or a starved worker for longer than that dropped the audio that
  arrived meanwhile (a burst of 30 frames lost 6). A recording now queues up to 30 s of audio before
  it sheds, for call, bridged, seat and room recordings alike.

## [1.12.0] — 2026-12-27

### Added

- **A WebSocket bot joins a running call: `attach_ws_bridge` `mode: join | whisper`.** The bot is a
  third participant of an answered two-party call. With `join` both parties keep hearing each other
  and hear the bot; with `whisper` only `whisper_to` (`offerer` or `answerer`) does. The bot hears a
  mono mix of both parties. The call is held in the decoding actor, with no re-INVITE and the keys,
  latch, gate and ICE selection untouched: a plain, SDES, DTLS, ICE or transcoding call alike.
  `detach_ws_bridge`, a bot that closes or stops, and a delete end it, restoring the call, with one
  `ws_bridge_ended` stamped with `mode` and `whisper_to`. A re-offer at the same rates (an ICE
  restart included) keeps the bot; one that changes a rate ends it (`transport_error`). A party on
  hold (`sendonly` or `inactive`) is sent no bot, and what the bot says meanwhile is dropped, not
  played late on resume. A hold by the party that hears the bot never ends the join, with or without a
  tap on the call. A checkpoint of a joined call carries a marker of the mode; the standby restores
  the call on its decoding actor without the bot and reports `ws_bridge_ended` (`restored`) once (a
  checkpoint taken while the attach is still dialling carries no marker). Refused before any dial:
  `ws-takeover-join-party`, `-mode-mismatch`, `-already-bridged`, `-join-profile`,
  `ws-takeover-whisper-to-missing` / `-unexpected` and the takeover's own tokens. A party in DTX on a
  negotiated comfort-noise type (RFC 3389) keeps the bot audible (the type is matched against the
  party's own answer on the answerer's side only). An end of the join that panics is retried by the
  1 s sweep and, after three failures, forced: the bed is dropped, the relay restored and the one
  `ws_bridge_ended` sent (`transport_error`). The task that restores ended joins survives a panic in
  one restore.
- **Recordings and tees of a joined call mirror what each party heard.** The bot is on the heard
  channel of its hearer only (the offerer for a join, `whisper_to` for a whisper; with the offerer on
  hold, the answerer). For an actor recording the other channel is swapped for the egress toward the
  hearer when that is the answerer; a recording of a crypto bridge and a WebSocket tee swap the
  channel that carried the other party's plaintext. A tap attached while the join runs, also while the
  bot is still dialling, gets the same view, and a re-offer re-applies it on the new actor. Ending the
  join (a detach, the bot closing, a forced end) clears the view, so no tap stays muted on a call that
  keeps its actor. SIPREC stays each party's own ingress, a pcap capture is the wire and X3 delivers
  what the target hears.
- **Contract.** New proto types: `WsBridgeMode` (`takeover` default, `join`, `whisper`; an unknown
  mode fails the frame, like `TakeoverParty`), optional `mode` / `whisper_to` on the attach and on
  `ws_bridge_started` / `ws_bridge_ended` (omitted when absent), and the end reason `restored` (an
  older consumer reads it as `unknown`). The engine lists `ws_bridge_join` in `node_info`: gate
  sending a mode other than `takeover` on it, since an older engine ignores the field and takes over
  the offerer. The snapshot record gains an optional `ws_join` marker (the version is unchanged: an
  older standby ignores it and restores the call without it).

### Changed

- **A bot's inbound WebSocket message is capped at 256 KiB on every stream.** The cap applies at the
  dial, so the takeover, `attach_ws_tee`, `attach_ws_split`, `answer_local` with `ws_uri` and the join
  all share it: a larger message now ends the stream with a transport error, where the WebSocket
  library's own default (tens of MiB) applied before. A bot that stays under it is unaffected.
- **Every bot stream ends with the RFC 6455 close handshake, and nothing waits for it.** The
  takeover shell, `attach_ws_tee`, `attach_ws_split`, the standalone bridge and the join send Close
  and wait for the bot's, at most one second, in a task of the stream's own, instead of dropping the
  connection (which could reset it under audio the bot had not read) or aborting the task, which sent
  no Close at all. An end the engine causes (detach, delete, re-offer, the idle and consent sweeps)
  reports the end and returns without waiting: the stream's task finishes in the background and is
  aborted at two seconds (the takeover shell) or three (the other streams). A detach and a delete are no slower than before, and a silent bot no longer
  stalls the sweeper. `ws_*_ended` can be out before the bot has answered the Close.

### Fixed

- **Egress clock after a prompt, and the echo reference.** On a transcoded call the egress timestamp
  no longer jumps by the length of a prompt (or an overlay-only frame) when the party's packets were
  swallowed during it: time the engine spent on the clock is netted against the ingress gap, and a gap
  the ingress clock could not measure is discarded instead of carried as lead. The echo canceller's
  reference now includes prompt, overlay-only and comfort frames, not only transcoded audio.

## [1.11.1] — 2026-12-26

### Fixed

- Ending the last interception of a call held on the decoding actor, with a capture hold still on it,
  no longer waits forever on the node-wide interception lock (and with it every interception attach
  and detach on the node): the release that hands the call back to its bridge takes that lock only
  when the call still has an interception to carry. The interception and capture holds stay recorded
  when that release fails, and the carry runs whenever the call is back on its bridge. Two releases
  of one held call no longer overlap (a `detach_ws_bridge` racing a `detach_x3`).
- A relay-only rebuild after a takeover leaves a call alone whose last hold ended while it waited
  for the actor's attachments, instead of promoting a call that holds nothing.
- A recording that fails after a takeover read it leaves no sink and no view tag on the takeover, and
  one that moves from pending to registered during the read is no longer missed.
- A capture stop no longer holds the capture lock while it waits for the interception lock, so a
  stop and an interception detach on two calls cannot wedge both; a DTLS re-handshake answered
  while a held call is being handed back to its bridge is refused (`secure-release-in-progress`)
  instead of installed over it (any answer while one is under way is refused the same way, and a
  re-handshake whose release fails and leaves the call held is refused `secure-release-failed`), and
  a dropped release no longer leaves the hold marked. A capture given up under the capture lock no
  longer strips a capture begun meanwhile, and a failed release puts back only the interception and
  capture holds that still run.
- `stop_media` with a `play_id` whose URL fetch was already handed to the actor and cancelled
  answers `ok`, not "no playback is running".

## [1.11.0] — 2026-12-26

### Added

- **`attach_ws_bridge` takes `party`: `offerer` (default) or `answerer`.** A takeover of the
  answerer puts the bot on the `to_tag` leg and parks the offerer, on the media actor on every call
  (a plain relay included), with the same isolation, keys, association and selected pair as the
  offerer's. `ws_bridge_started` and `ws_bridge_ended` carry `party`. The channel of a tee or
  decoded recording that carried the other party's voice carries the bot: the first channel for
  the answerer (the second for the offerer). New refusals `ws-takeover-no-answerer` and
  `ws-takeover-party-mismatch`; `node_info` lists `ws_takeover_party`. An engine without it ignores
  the field and takes the offerer, so gate sending `answerer` on that feature. The proto crate gains
  `TakeoverParty` and the `party` field of the attach and the two bridge events (see the proto entry under Changed).
- **Play to the parked party of a takeover.** During a WebSocket takeover on the actor path,
  `play_media` (and `play_dtmf`, `stop_media`) naming the parked party plays to it on its own stream,
  contiguous with the silence around it, without the taken party or the bot hearing it. A play naming
  the taken party is refused `play-media-party-taken-over` (`play-dtmf-party-taken-over` for DTMF).
  `detach_ws_bridge` stops every prompt toward the parked party before the parties are reconnected, each
  reporting `play_finished` `stopped`, so none started on the controlling connection leaks into the direct call.

### Changed

- **A held call can be taken over, and its taps follow.** `attach_ws_bridge` no longer refuses a call
  a WS tee, a decoded recording, SIPREC, a pcap capture, a DTMF block or an interception holds
  (`ws-takeover-call-is-held` is gone; echo-test mode is refused `ws-takeover-echo`). The taps keep
  running through attach and detach: no restart, no second tee `start`, one recording file, one
  capture. The "what the taken party hears" channel of a recording and of every tee (the callee
  channel) carries the bot, the taken party's own voice stays its ingress, and the parked party is not on
  the channel that carries the bot while the party is taken, across a re-offer too (an ingress-only
  recording carries each party's own voice); pcap and X3 record the
  wire, SIPREC keeps each party's ingress, and the taken party's DTMF goes to the bot. Taps started
  during a takeover get the takeover view. A held plain relay takes the actor path and, after the
  detach, goes back to a relay-only actor (verbatim forward, the peer's own SSRC, RTCP end to end),
  and to the kernel relay when its last tap goes; an interception never changes what a party receives. A pcap capture survives a
  hold, except the RTCP of a bridge with a separate RTCP port (no rtcp-mux), which is not recorded
  from the first hold on. The first source of a multi-source tee is refused `ws-takeover-multi-source-tee`, a source
  of a multi-source recording `ws-takeover-multi-source-recording`, a call with a prompt in flight
  `ws-takeover-prompt-playing`, and one whose parties number a format differently
  `ws-takeover-payload-type-map`; a taken-over call is refused as a source in turn. An
  attach the actor applies after the engine gave up on it is ignored.

### Fixed

- A crypto-bridged (SDES, DTLS) call with an interception or a pcap capture on it goes back to its
  bridge when a takeover or split is detached, as one without them does. It used to stay on the
  decoding actor, because those holds counted as a reason to keep it there; the bridge carries both
  itself, and their taps are re-installed on it. The parties receive the bridge relay, each the
  peer's own stream.
- A relay-only rebuild after a takeover is refused on a single-leg call and while a split is
  marked, and puts the attachments back if a hold arrives meanwhile.
- A decoded recording that starts while the answerer is being taken gets the bot on its first channel
  from its first frame, and a failed start no longer releases a recording hold another recording still
  needs.
- A prompt playing toward one party of an isolated call (a takeover, or a split) no longer cuts off the
  other party's audio to the bot, the forks and the recordings: the decode ran only when nothing was
  playing. On a split the egress tap of a direction a prompt plays toward is fed by the prompt only
  (the other party's voice is not written into it as well).
- A DTMF burst (`play_dtmf`) now moves the egress RTP timestamp on by the ticks it occupied, so the
  audio after it continues at the stream's clock (RFC 4733 §2.5.1.2, RFC 3550 §5.1).
- A URL fetch that finishes while a takeover is detached can no longer start playing into the
  reconnected call: the cancel is carried to the actor, which refuses a start whose fetch was cancelled.

### Changed (proto, source-breaking)

- `Command::AttachWsBridge` is now a newtype variant, `AttachWsBridge(WsBridgeAttach)`, and
  `Event::WsBridgeStarted` / `Event::WsBridgeEnded` are `#[non_exhaustive]`. A consumer that builds an
  `AttachWsBridge` or matches either event exhaustively must update: build the attach with
  `WsBridgeAttach::new(..)` and its `with_profile` / `with_metadata` / `with_party` setters, build the
  events with `Event::ws_bridge_started` / `Event::ws_bridge_ended`, and add `..` to the event
  patterns. The JSON wire is byte-identical. `WsBridgeAttach` is `#[non_exhaustive]`, so a field added
  later does not break a consumer again.

## [1.10.1] — 2026-12-22

### Fixed

- **The far party of an app's phone call is never shown the association's ICE credentials.** On `offer`
  with an `association` of `side: near` the far party's offer carried the ICE credentials of the app's
  own session, which key the connectivity checks toward the app's transport. That leg now runs without
  ICE, as with `ice: remove`, whatever the profile's `ice` says; the app's half is unchanged. ICE toward
  such a far party needs credentials per leg and is not available yet.
- **An app's phone call refused a far party that needs `rtcp_mux`.** On `offer` with an
  `association` of `side: near` the profile describes the far party, but an `rtcp-mux` directive was
  refused as `association-profile`. Only `ws_uri` and `fax_passthrough` are refused now; the far half
  honours `rtcp-mux`, SDES, plain RTP and codec flags like any call, and the app's half keeps the
  association's multiplexed port whatever the directive says. A DTLS-SRTP far party on the borrowed
  leg is still not supported and is refused as `secure-offerer-unsupported` with that reason. Side
  `far` is unchanged.

- **The echo canceller locates the echo of speech and latches convergence on noisy lines.** The
  delay estimator discarded a whole correlation block (about 25 frames, 4096 samples) whenever one
  frame tripped the per-frame Geigel screen, and that trips whenever the echo of a loud syllable
  lands on a quieter far frame, so with a speech-like far end it often never located anything and
  the leg was passed through uncancelled. Every frame now feeds the correlation, the blocks are
  Hann-tapered (without it two unrelated talkers read as an echo off the block edges), and the
  first lock needs three consecutive confident peaks at one lag, so false locks on a line with a
  talker and no echo fall below what they were, and an echo of speech now locks within three
  seconds instead of late or never. The MDF two-path detector also latched on a single
  block at about 7 dB of ERLE, and on a noisy line never latched at all (an echo less than about
  10 dB over the noise never removes 10 dB), so the filter learned the caller. It now needs three
  blocks that remove 10 dB, or, after about 3 s of far-end audio, one echo-only block.
- **The two-path MDF echo canceller repairs a filter that learned the caller or lost the path.**
  Locking early means the filter now bootstraps while a caller is still talking (hello over a
  greeting), and a filter that had latched converged then stayed frozen at that poor state for the
  rest of the call, as it also did after an in-place echo path change. The MDF now runs the usual
  second filter (the foreground/background scheme of Valin, IEEE TASLP 2007): a background filter
  that adapts on every far-end block whatever the double-talk detector says, copied over the
  protected foreground once its smoothed residual is at most a quarter of the foreground's while it
  reads as echo-only, over a run of 32 blocks (about half a second when every block qualifies; a
  block that does not takes one off the run, so it completes after 62 blocks when three in four
  qualify and never when only half do), reset to the foreground
  when it diverges so a caller it learned does not linger, and restarted from zero when its
  residual stays above the microphone for 32 consecutive far-end blocks (a caller over the start of
  the call at a low echo gain blows both filters up, the foreground is held by its freeze, and the
  background alone could only bleed the damage off over tens of seconds). The foreground still
  produces the output and keeps its double-talk freeze, and nothing releases it. Limit: on a line
  whose noise caps the cancellation under about 10 dB the background rarely reads as echo-only for
  long enough, so a foreground wrecked there is repaired late and often only partly. Cost: one
  more weight array per partition, so a wideband long-tail leg's state goes 238 KiB to 303 KiB at a
  512 ms tail and 424 KiB to 552 KiB at 1 s (about 8.0 KiB per partition instead of 6.0). Until the
  foreground first freezes, and again after each copy or reset, the background is the same filter
  as the foreground and is not run, and that is the only state the existing white-noise cost points
  time (`aec_long_tail`, one filter). On speech the foreground freezes within seconds of a caller
  speaking over the far end and the two stay parted, each block then paying both filters: about
  1.7x the single filter at every tail and rate, as the mean over a call with a caller one second in
  eight, and about 1.8x while both filters adapt (`aec_parted_state`, speech-shaped far end, line
  noise; on one pinned laptop core 47 and 105 µs per 20 ms frame at the 64 ms tail, 541 µs and 1.2 ms
  at 1 s, 8 and 16 kHz, so a 1 s tail at 16 kHz is about 6% of a core per leg on average, not 3.6%,
  and ~1.3 ms, ~6.5% of a core, sustained with both filters adapting: size by that ceiling). The
  default estimating build (64 ms filter, 256 ms search) in the same state costs 61 and 137 µs per
  frame at 8 and 16 kHz (`aec_parted_state` `production`), about 29% above the 64 ms long-tail row;
  the 42 and 93 µs of `aec_double_talk` is its cheap frozen state. These AEC benches are
  compile-checked in CI, not regression-gated. The
  Geigel-gated MDF (`with_mdf` without `with_two_path_dtd`) has no background and is unchanged.
- **Delay reports and metrics after the estimator change.** A leg whose peaks were confident but
  never confirmed at one lag now reports `NoEchoFound` instead of never locked, so
  `siphon_rtp_aec_delay_never_locked_total` falls and `siphon_rtp_aec_delay_weak_locks_total` rises
  by the same legs at upgrade: `never_locked` now means no far-end block was ever correlated.
  `siphon_rtp_aec_delay_rewidens_total` no longer counts moved paths alone: a few seconds of
  talk-over flattens the surface and widens the scan too.
  These two entries fix the NCC double-talk freeze on echo-only audio and the delay estimator
  starvation listed as not fixed in the 1.10.0 pre-peak entry.

## [1.10.0] — 2026-12-22

### Added

- **`attach_ws_bridge` takes over the offerer of a secure, ICE or transcoding call inside the media
  actor.** The legs never move: the actor feeds the bot what the offerer says, plays the offerer what
  the bot says, and parks the other party on digital silence on its own stream (keys, latch and
  egress untouched, no re-INVITE, no new DTLS handshake; a plain-RTP ICE relay is promoted into the
  actor first and so gets the engine's own SSRC). `detach_ws_bridge` restores the
  direct path on the same streams. New refusals: `ws-takeover-seated`, `-already-bridged`,
  `-dtls-pending`, `-bundled-video`, `-renegotiation`; `checkpoint` refuses a call a takeover holds.
  A re-offer that changes the taken party's rate ends the stream (`ws_bridge_ended`,
  `transport_error`) and keeps both parties isolated until detach. A call with text, T.38 or video is
  refused (`ws-takeover-text`, `-fax-passthrough`, `-bundled-video`), and so is a re-point of an actor
  takeover (`-already-bridged`: detach, then attach). A leg the bridge cannot decode is refused
  `ws-takeover-undecodable`, and a call that is a source of a multi-source tee
  `ws-takeover-secondary-source`, with or without an interception.
- The media actor now delivers detected DTMF presses to its fork sinks.

### Changed

- **`attach_ws_bridge` refusals.** An unanswered secure or ICE offer is now
  `ws-takeover-not-answered` (it was `ws-takeover-secure-offerer` / `ws-takeover-ice-offerer`); a
  transcoding or already-promoted call is taken over instead of refused
  `ws-takeover-not-a-plain-relay`; a call the engine answered itself and that has since gained a far
  party is refused `ws-takeover-answer-local`; a `ws_sample_rate` the bridge cannot serve is refused
  `ws-takeover-sample-rate` (it had no token). The runtime `-secure-offerer`, `-ice-offerer` and
  `-not-a-plain-relay` refusals are gone; `offer` and `answer` with `ws_uri` still make the first two.
  `node_info` lists `ws_takeover_actor` on an engine that takes such calls over.

### Fixed

- **A pcap spool capture's file goes forward in time.** Several media actors feed one capture
  (each party's ingress, the egress toward each, a crypto bridge's copies), each stamping its packet
  before queuing it, so a packet stamped earlier could be written after a later one: the file
  stepped back by up to about 2 ms, and a reader merging by timestamp misplaced it. The writer now
  holds records for 100 ms and writes them in timestamp order, releasing one once a record that
  much newer has arrived or the clock is that far past it, so a quiet call's last packets and a
  failing disk are still on disk or noticed within the window. A record later than the window is
  still written, next, and counted as `late` in the `pcap capture finalized` log line.
- **Echo canceller now covers the part of the echo path that precedes its strongest tap.** The
  delay-estimating canceller aligned its first filter tap exactly on the located correlation peak, so
  any energy a path carries before that peak was never modelled and capped the echo return loss
  enhancement at a few dB. A linear-phase resampler pair does exactly that, which is what a leg gets
  whenever the WebSocket wire rate differs from the codec rate (G.711 caller, 16 kHz bot): the bot
  heard itself and the barge-in echo veto (10 dB) never fired. The filter now starts 2 ms ahead of
  the located delay (a duration, scaled with the rate) and is 2 ms longer, so the reach past the
  located delay is still the configured tail; the MDF gains one partition at the engine's 64 ms
  tail, which costs about 15% per frame on the estimating build (about +3.6 µs at 8 kHz, +7.6 µs
  at 16 kHz per 20 ms frame; the long-tail build is unchanged, the time-domain estimating build
  costs 4 to 7% more). Applies to the MDF and the
  time-domain delay-estimating builds. A symmetric 4-tap path goes from 2.4 dB to 72 dB, an 8 kHz party on a 16 kHz wire from 9 dB to 27 dB. The reported delay
  (`estimated_bulk_delay`, `bulk_delay_samples`) is still the located one, and `tail_samples()` the
  configured one. Not fixed here: full-band noise through a 2:1 down/up resampler pair aliases near
  the party Nyquist and tops out near 20 dB for any linear canceller; the NCC double-talk detector
  can freeze adaptation on echo-only audio; and the delay estimator can starve, because one frame
  whose peak is within about 6 dB of the far frame's peak trips the per-frame Geigel screen and
  discards the whole correlation block. The starvation affects equal rates and modulated
  (speech-like) far ends with a loud echo as much as converting rates.

## [1.9.0] — 2026-12-19

### Added

- **Per-call media pcap spool capture.** A call flagged with `ProfileFlags::capture`, or a live call
  given `start_capture`, is written to `<pcap_spool_dir>/<pcap_layout>/<name>.<node_id>.media.pcap`:
  both hops of every packet, what the engine received and what it sent on (after transcode and
  RTCP translation, before SRTP protection, so SDES, DTLS and bridged calls capture plaintext RTP),
  with wall-clock timestamps and each hop's own source and destination; a file is about twice the
  size of an ingress-only one. `coverage: leg` (default) writes one file per party leg, named by that
  leg (the offer's flag is the offerer's leg, the answer's the answerer's), holding that party's
  media both ways; `coverage: call` writes the whole call into one file. `stop_capture` takes a
  coverage too, and `pcap_finalized` names the party's `from_tag`. It is a `.part` until it closes, then fsynced and
  renamed, and `pcap_finalized` reports the path, the packets written, the packets dropped and why
  it ended (`stopped`, `call_deleted`, `write_error`). RTCP and text are kept whole, telephone events
  whole by default, and audio cut to its RTP header (12 bytes plus CSRCs and extension) with the
  original length, the IP and UDP lengths and the UDP checksum still describing the full packet, so
  Wireshark shows a truncated RTP packet, not a malformed one. A capture holds the call off the
  kernel path while it runs (the relay stays in userspace, including a separate-port RTCP) and
  gives it back when it ends, whether by `stop_capture`, a deleted call or a failed write (the daemon's once-a-second sweep ends a capture whose writer failed, releasing its hold and its RTCP routes; another hold, such as a recording or an X3 tap, keeps the call in userspace). `start_capture` is idempotent for the same name and refused for
  another. Retention is a sweep on the daemon's one-second loop: files past `pcap_max_age_secs`,
  then the oldest past `pcap_max_total_bytes`, never a file still being written. New keys
  (all also `--pcap-*` flags): `pcap_spool_dir`, `pcap_layout`, `pcap_max_age_secs`,
  `pcap_max_total_bytes`, `pcap_sweep_interval_secs`, `pcap_buffer_packets`, `pcap_audio_max`.
  Metrics: `siphon_rtp_pcap_captures`, `siphon_rtp_pcap_packets_written_total`,
  `siphon_rtp_pcap_packets_dropped_total`, `siphon_rtp_pcap_files_finalized_total`.
  A node with no `pcap_spool_dir` refuses every capture request with that reason and allocates
  nothing for it. A request for `full` audio on a node whose `pcap_audio_max` is `header_only` is
  refused, not reduced. `node_info` lists `pcap_capture` on a node with a spool and
  `pcap_capture_audio_full` where its ceiling allows full audio, so a controller can leave a
  capture out of an offer the node would refuse. A call on a crypto bridge (SDES or DTLS-SRTP relayed without
  decoding) is captured as the plaintext the bridge holds between its transforms, RTP and RTCP
  (rtcp-mux and a separate port), both hops, each stamped with the address the datagram really came
  from or went to (a NATed peer's latched address, not its signalled one) and never as ciphertext.
  Limits: separate-port RTCP of a transcoded call or a floor call is not captured; prompts and
  comfort noise are captured where they go out through the call's own send path, mixed conference
  output and the SRS tee are not; a capture is refused on a data-only call (the offer flag by name),
  a conference seat and a WebSocket takeover.

### Fixed

- **RTCP follows the RTP a bridge renumbers.** A crypto bridge that moved a stream's sequence
  number, timestamp or SSRC (a hold continuation, a restart of the sender's numbering, a re-key, a
  fresh SSRC after a lost stream position) relayed its RTCP untouched, so the far peer's sender
  reports named a timestamp and an SSRC that were not on the stream it received, its report blocks
  described a stream the sender never sent, and a NACK named the wrong packets. The RTCP is now
  translated with the RTP (RFC 3550 §7.1), by the same offsets and at the same epoch, between the
  SRTCP unprotect and protect (RFC 3711 §3.4): sender SSRC and RTP timestamp, report block SSRC and
  extended highest sequence number, SDES and BYE sources, and the SSRCs and sequence numbers of
  RFC 4585 NACK, PLI and RFC 5104 FIR. Sender counts stay monotonic across a restart, a hold and a
  new key. It covers the SDES bridge and the DTLS bridge in every direction, on the muxed port and
  on a separate RTCP port.
  A compound that cannot be translated, because it is malformed or wrongly padded (the count is a
  multiple of 4, RFC 3550 §6.4.1), is dropped (logged at `debug`) rather than relayed untranslated. A report
  block's cycle count returns with its sequence number, including a receiver that wrapped during a
  hold, a restart and a resync. Sender counts follow the reports' NTP order, in each stream's record.
  A bundled leg's mixed audio and video compound is mapped stream by stream. A compound the
  translator cannot be sure of is withheld whole, never sent partly (no dropped
  report block, no Sender Report turned into a Receiver Report, no cut SDES chunk): a stream whose
  numbering is not fixed yet or whose sequence cycle cannot be told, a source whose record was given
  up (a ring of eight tombstones, then every reference to an unknown source for the life of the flow), two flows
  disagreeing on an SSRC (a flow that carries it unrenumbered still counts), and a Sender Report that
  is not strictly newer by NTP while its totals carry a base or in the three reports after a
  restart, or is of the old epoch after a restart. The flow's counts move only
  when the compound has been sent (after SRTCP protect and a successful send), so one the leg cannot
  seal or send moves nothing. A cycle settles from the
  extended numbering on both sides. Everything a flow knows of a stream (what it sent of it, the
  epoch and offsets it numbers it by, whether its cycle is known, the totals of its Sender Reports) is
  one record in one fixed table of eight that gives a stream up whole, so no two views of a stream
  can disagree; a stream given up while its RTCP depended on the record leaves a tombstone (a ring of
  eight) and whatever names it is withheld until its RTP returns, when it is placed against the last
  packet sent of it and its totals are handed back. A
  Sender Report never gives a stream up: a source with no record and no free one is withheld, and so is
  a compound with more than eight Sender Reports, also on a flow that renumbers nothing; each Sender
  Report of a compound is decided as the occurrence it is, so a repeated one is never relayed by what
  was decided of the report it repeats. A stream that returns after its tombstone was overwritten
  cannot be placed: what needs its cycle, and its Sender Reports, are withheld for the life of the
  flow. After a peer's
  new association a receiver's reports are still translated by the numbering of what was sent, and
  the source's Sender Report is withheld until its next packet fixes the new one. An epoch rebuilt
  or resynchronised on a stream continued across a hold counts the continuation, and a wrap it
  crossed, once. A
  continuation that only moves the cycle, and a re-key, keep the receiver's cycle, and an unsettled
  cycle settles after eight packets in order. A sender without a wallclock (zero NTP) keeps its
  reports, placed by their RTP timestamp on a stream numbered by an epoch and by arrival on a flow
  with no epoch. REMB targets and the APP sender are translated. XR, an
  unknown packet type and feedback this code does not read are cut out whole on a flow
  that renumbers anything, and the rest of the compound goes on translated and commits as usual; a
  flow that renumbers nothing passes them.

- **An SDES caller's re-offer re-keys its WebSocket takeover.** A far end that re-offered with a new
  `a=crypto` after the takeover was attached was answered with its own key echoed back, and the
  takeover leg kept the old inbound key, so every later packet failed SRTP authentication and was
  dropped as `auth` (RFC 4568 §6). The call now keeps the engine's and the caller's keys, the
  re-offer is answered with the engine's key restated under the accepted line's tag (RFC 4568
  §5.1.3), and the live leg follows the new key in place once the answer is built. A repeated key
  keeps its rollover counter and send window (RFC 3711 §3.3.1, §9.1); a new key from a caller that
  moved to another port (same IP, same SSRC) opens a fresh context at ROC 0 (RFC 4568 §7.1.4, §6.4),
  and one from an unmoved caller carries the rollover over. A caller that moves IP, or takes a new
  SSRC on a new port, is not followed on the takeover leg (its gate and latch are unchanged). The same holds for an `answer_local` / `offer_local` call
  on the engine's own pipeline and for a bot attached to it later. A re-offer that drops SDES or its
  suite is refused by name instead of being answered as plain RTP, and a refused re-offer leaves the
  old keys in place. The source gate and latch are untouched; the old inbound key stops
  authenticating at the switch.

## [1.8.0] — 2026-12-19

### Added

- **Per-attach `metadata` on `attach_ws_bridge`.** An optional opaque JSON object (at most 4096 bytes,
  `MAX_WS_METADATA_BYTES`) sent unread as `metadata` in the `start` frame of the bot's socket, so a bot
  handed a caller back can be told why. A re-point sends the new attach's value, an attach without one
  sends none. Refused by name (`ws-metadata-not-an-object`, `ws-metadata-too-large`) before anything is
  dialled. Absent on the wire when unset. An older engine ignores the field silently (verb ok, `start` without
  it), so check `node_info` `features` for `ws_bridge_metadata` first.

- **Several WebSocket tees per call.** `attach_ws_tee` and `detach_ws_tee` take an optional
  `stream_id` (1 to 64 bytes of `[A-Za-z0-9._:-]`, refused with `ws-tee-stream-id`). Tees with
  distinct ids run side by side, each with its own direction, channels, rate, WebSocket and task, so
  one call can be transcribed and streamed to a second listener at once. Attaching an id replaces
  only that tee; without an id the tee is the call's default tee, exactly today's behaviour.
  `detach_ws_tee` without an id detaches only the default tee. A call carries at most 4 tees
  (`MAX_WS_TEES_PER_CALL`); a new id past that is refused with `ws-tee-limit`, a replacement never
  counts. `ws_tee_started` / `ws_tee_ended` carry the stream id (the given one for a named tee). Deleting
  the call ends every tee. The tee fan-out stays allocation free (zero-alloc test and a two-tee
  bench), `node_info` `features` gains `ws_tee_streams`, and the `siphon_rtp_ws_tees` gauge counts every tee. Additive on the wire.

## [1.7.0] — 2026-12-18

### Added

- **Why a leg dropped a datagram.** A WebSocket takeover leg counts each refused datagram under a
  reason (`source`, `latch`, `auth`, `replay`, `not_srtp`, `unknown_mki`, `unkeyed`, `payload_type`,
  `mailbox_full`, `ice_pending`). The end-of-call CDR line gains `dropped_by_reason` and
  `Event::CallSummary` legs gain `packets_dropped_by_reason` (additive, absent when empty). The breakdown is kept on the call, so it still sums to `packets_dropped` after a detach and a later attach.
- **`asymmetric` profile flag: a leg that never learns a source from media.** rtpengine's flag, with
  its meaning: send to the SDP address only. It is per leg: the leg of the party whose profile carries
  it installs no latch (`LatchPolicy::Off` on the plain relay, userspace and XDP; none on the SDES and
  DTLS bridges, the decoding actor and its hold, split and release rebuilds, the WebSocket takeover,
  the fax and floor streams, conference and forwarding seats and a seat's video), while the other leg
  of the same call keeps its normal latch (flag only the hop leg between two engines). A stray from
  any port cannot take the reply direction (it is still relayed when it comes from the signalled IP),
  and a re-offer moves the destination at once. The source gate and SRTP authentication still apply;
  with no peer address known the gate admits no source (new `SourceFilter::Closed`, kernel source
  kind `NONE`). A leg is flagged when it is created (`offer`, `answer`, `offer_far`, local verbs),
  stays so across re-offers and answers that omit the flag, and survives checkpoint and restore.
  Turning a running learning leg Off is refused (`asymmetric-after-setup`), and `asymmetric` with
  `symmetric` is refused on every verb that carries a profile (`asymmetric-conflicts-with-symmetric`).

### Fixed

- **A WebSocket takeover decodes every format its answer settled.** An answered `offer_local` call
  whose answer listed several formats (`m=audio ... 0 8 101`) decoded only the first, so a far end
  that sent the second (RFC 3264 §6.1 lets it send any answered format) had every packet refused:
  `packets_dropped` full, `media started` never, nothing at `warn`. The bridge now builds a decoder
  per answered format that shares the first one's rate, channels and packetization (G.711 PCMU and
  PCMA, for one) and decodes each packet with the decoder of its payload type, the uplink only; each
  decoder keeps its own state across a switch and a lost packet is concealed by the decoder of the
  packet before it. A payload type the answer never settled, or one whose decoder cannot share the
  leg's PCM shape (G.722 beside PCMU: 16 kHz PCM on an 8 kHz RTP clock), is still refused, counted as
  `payload_type`, and never decoded by another format's decoder; a new source resets the repeat
  tracking of every decoder, not only the one that decodes next. The downlink keeps the first
  answered format.
- **A takeover leg dropped media without saying so.** A secure takeover leg that held no key, an
  authentic packet on a payload type the decoder does not take (RFC 3264 §6.1 lets the peer send any
  answered format) and a full bridge mailbox were counted in `packets_dropped` and logged at `debug`
  or `trace` only, so a leg could refuse every packet with nothing at `warn`. Each now warns once per
  flow naming the reason, and the replay and authentication refusals of a secure takeover leg use the
  per-reason warning the other SRTP consumers already had.

## [1.6.0] — 2026-12-17

### Added

- **A crypto bridge between two DTLS associations.** A call with DTLS on both legs that needs no
  decoded audio is relayed on the bridge instead of the decoding path 1.5.0 used for every such call
  (which still carries a codec mismatch, `record_call`, noise suppression, echo cancellation, beep
  detection and `ws_tee`): each datagram is unprotected under the sender's
  association and protected under the receiver's (RFC 3711), the payload never decoded, so any codec
  crosses. Nothing crosses until both handshakes are done, and what arrives before is dropped
  before its own association opens it. X3, a tee and a recording tap the plaintext between the two
  transforms; a `sendonly` re-offer, an ICE restart and a new certificate on one leg keep the other
  association. A re-answer that would move the call between the bridge and the decoding path is
  refused (`secure-dtls-both-renegotiation-unsupported`), and bundled video is declined.
  A leg without ICE latches its reply to the first authenticated source and drops a second stream
  from another transport (another port of the same address included), as the SDES bridge does; a
  party moved by a re-answer cannot re-latch from its old transport while it keeps its association.
- **Split and seat a call with DTLS on both legs.** 1.5.0 refused both
  (`secure-dtls-both-split-unsupported`, `secure-dtls-both-seat-unsupported`). `attach_ws_split` now
  isolates each party with both associations kept, through a `sendonly` re-offer, an ICE restart and
  a re-offer that keeps both certificates; a re-handshake of either party while split is refused
  (`ws-split-renegotiation`). `conference_seat` seats either party with its own association intact,
  and a prompt plays to the party it names alone. A call on the bridge is held in the media actor
  first: both legs move out whole (keys, rollover counters, replay windows, the latched source) and
  come back on release, each stream continuing under its SSRC, and neither association restarts.
  Hold, release and seat read each party's keying (none, SDES or DTLS) instead of assuming one DTLS
  party per call.

- **`forward_list` lists the calling controller's forwarding seats.** The verb answers the forwarding
  rooms the calling `controller_id` seated (answered seats and offers awaiting an answer), each seat
  with `from_tag`, `pending` and `idle_secs`, the quantity `forward_seat_inactive` measures. It is
  scoped like `list`: a peer controller's seats in the same room are never listed. A controller that
  restarted can find the seats it left behind and `forward_leave` them. `node_info.features` lists
  `forward_list`. The proto crate gains `Command::ForwardList`, `CmdResult::ForwardList`,
  `ForwardListRoom` and `ForwardListSeat`, all additive.

- **A quiet seat is reported again when its controller re-attaches.** A connection that claims a
  `controller_id` that already owns forwarding seats clears the seats' reported mark, so the seats
  still quiet get `forward_seat_inactive` on the next scan, once, on the new connection. Before, a
  seat reported to the previous connection stayed silent until it was heard from. `node_info.features`
  lists `forward_seat_inactive_reattach`. Events are delivered per connection: a superseded connection
  never receives what the replacement is owed, nothing is duplicated or reordered across the switch,
  and events raised while no connection is attached wait in a bounded buffer (oldest dropped first,
  a dropped quiet report is raised again by the next scan, and only the report that was dropped
  is undone, never a newer one of the same seat). A command that runs as a task of its own holds
  its controller identity from the moment the connection accepts it, so the connection ending first
  cannot release the identity; a command whose identity is already gone is answered with an error).

### Changed

- **The bar on a superseded port now runs out after 2 s.** Since 1.5.0 a peer that a re-answer moved
  to a new port could not re-latch from the port it left until something else latched: on a plain
  relayed leg (loopback and XDP), on the SDES bridge and, in this release, on both-DTLS calls and in
  the media actor. A party that re-offered a new port but went on sending from its old one stayed
  mute for the rest of the call. Every one of these bars now lifts 2 s after it was set even when
  nothing has latched, which still covers the old socket's stragglers, and keeps its original
  deadline when a hold, a release, a seat or a flow rewrite carries it. The XDP flow value grew a
  deadline field (40 to 48 bytes), so the loader and the eBPF program must come from the same build.
- **Quieter default log for browser DTLS handshakes.** A DTLS-1.3-capable browser offers TLS 1.3
  extensions (`supported_versions`, `psk_key_exchange_modes`, `key_share`) in its DTLS 1.2
  ClientHello, which a DTLS 1.2 server ignores (RFC 5246 section 7.4.1.4, RFC 8446 section 4.1.2); the
  DTLS library logged each as a warning, so every browser-to-browser call printed several. The
  built-in default log filter now caps the two hello-parsing modules at `error`. An explicit
  `RUST_LOG` or `log_filter` is used verbatim, unchanged.

### Fixed

- **A re-offer that moves a peer before its first packet no longer lets the replaced port latch.**
  The superseded-transport bar was only set from an existing latch, so when the move came before
  anything had latched, the old socket (still sending for a short while) took the empty latch and
  the new port's stream, with another SSRC, was refused for the rest of the call (#654). The loopback and
  XDP datapaths, the SDES bridge and the both-DTLS relay now bar the previously signalled
  destination in that case, for the same 2 s window, as the userspace latch already did.
- **The in-kernel XDP forward path now loads.** The kernel verifier rejected the classifier at
  `BPF_PROG_LOAD` (observed on 6.12 and 7.3: "R1 offset is outside of the packet" on the first
  payload byte), so the XDP datapath could not start at all. It has not loaded since the in-kernel
  forward relay was added (v0.2.0). The UDP header address is now derived once (RFC 791 IHL, 20 to 60
  bytes) with an opaque add so the compiler cannot fold the variable header length into the packet
  pointer, and every UDP and payload access is a bounds-checked constant offset from it. No
  behaviour change. The veth smoke test now fails on a program load or verifier failure instead of
  skipping, and CI runs it as root.

- **A control connection whose peer stops reading is closed.** Writes of events and responses to a
  control connection had no deadline: once the peer's receive window and the socket buffers were
  full, the connection task blocked in the write forever, never returned to the select that watches
  for eviction, and a connection superseded by a reconnect under the same `controller_id` kept its
  socket and task. A control write that makes no progress for 5 s (the deadline restarts whenever
  bytes are accepted, so a slow reader that keeps draining is left alone) is logged at warn with the
  client and controller identity and ends the connection, so the registration is released and the
  superseded connection goes away.
- **A controller that holds only forwarding seats keeps its identity across a disconnect.** The
  keep-alive check counted calls and mixing-room seats but not forwarding-room seats, so a controller
  with only forwarding seats (answered, or offered and not yet answered) had its identity reaped and
  its event channel dropped on disconnect. Its old seats kept sending `forward_seat_inactive` into
  the dropped channel, and the controller that reconnected under the same `controller_id` never saw
  them. A forwarding seat now records the identity that seated it and holds that identity while it
  lives; the identity is released when the last seat or offer ends, including by the idle-room and
  unanswered-offer reapers. An identity is also never reaped while a command of it is in flight.
- **A NATed ICE party is heard on the decoding kinds of an ice-lite engine.** A party whose checks and
  media come from its NAT mapping rather than its `c=` (a browser behind NAT signals its srflx
  candidate) heard nothing and was heard by no one on `Media`, `SrtpMedia`, `SrtpOffererMedia`,
  `SrtpTranscryptMedia`, `DtlsMedia`, `DtlsOffererMedia`, `DtlsTranscryptMedia`,
  `DtlsOffererTranscryptMedia` and, on both of its legs, the new `DtlsBothMedia`: the media actor refused its media as an unsignalled source and sent
  its own to the `c=`. The actor now follows the source the lite responder's nominating check
  validated (RFC 8445 §7.3.1.5, §12.1.1), holds its egress until there is one, and keeps following a
  later nomination, also across a re-offer and while a crypto bridge is held in the actor. The bridge
  kinds and `--ice-full` were not affected. A source no check validated is still dropped.
- **A relay promoted into the media actor sends to a NATed ICE party.** A relay promoted for a
  feature that needs userspace (a DTMF block, a recording, echo, a split) aimed its egress at the
  `c=` of each ICE leg and never latched it, so a call between two NATed ICE parties went silent
  the moment it was promoted. The promoted actor now follows the selected pair too.
- **A lite peer of a lite engine is carried again.** Without `--ice-full`, a peer that signals
  `a=ice-lite` never sends a check, and neither does the engine (RFC 8445 §8.2.2), so the layer-4
  gate dropped all of its media: it heard the call and nobody heard it. Its leg now runs as a non-ICE
  leg, on the signalled-source gate and the signalled address.
- **A media actor rebuilt by a re-answer keeps the full agent's pair.** Under `--ice-full` a re-answer
  with the same ICE credentials keeps the running agent and the pair it selected, and the selection is
  reported only when it changes, so the actor the re-answer rebuilt sent to the `c=` again and refused
  the party's media. The rebuilt actor is now seeded with the selected pair.
- **`delete` frees a split call whose recording or tee started on a crypto bridge.** A decoded
  recording or a WebSocket tee on an SRTP or DTLS-SRTP bridge decodes a copy of the bridge's
  plaintext, and a WS split moves that copy's tap from the bridge into the media actor. `delete`
  and `stop_recording` (and a tee's end) removed the tap from the bridge only, then waited without
  a bound for a decoder the actor still fed. The command never answered and blocked every later
  command on its lane; the call's actor, bridge state and sockets stayed in place, no
  `recording_finished` was sent, and the open recording kept decoding whatever still arrived on
  the call's ports. The actor now removes the tap too, confirmed before the engine goes on, and
  the removal stops the tap's decoder outright, so a tap a concurrent hold or release hands back
  afterwards is dead and is dropped wherever it lands. The wait
  for each decoder is bounded at 2 s, past which the decoder is aborted with an error log naming
  the call and the recording. `delete` also tears down the media path and releases every socket
  even when a recording is slow to close. The recording still ends with `recording_finished` and
  `call_ended`.
- **The DTLS leg of a one-association relay is latched.** A DTLS-SRTP peer on a DTLS-to-plain or
  DTLS-to-SDES relay (`Dtls`, `DtlsOfferer`, `DtlsTranscrypt`, `DtlsOffererTranscrypt`) not managed
  by ICE, whether gated on any source (signalled `symmetric`) or on the address alone, had no reply latch: a second transport sending a stream
  under a new SSRC that authenticated under the peer's association was relayed beside the peer's
  own, and the reply stayed on the signalled address for a peer behind a NAT. The leg now adopts the
  first authenticated RTP source, follows a NAT rebind that keeps the stream's SSRC (RFC 3550 §8,
  RFC 4961), refuses any other source (`NewSource`), and sends the reply, the association's own
  handshake records included, to the latched source. A renegotiation keeps the latched stream while
  the peer does not move and refuses the moved peer's old transport while the association is kept
  (a new association lifts that bar); a leg handed to the decoding
  actor carries its latch with it and takes it back.
- **A repeated answer no longer lifts the SRTP bridge's superseded-port bar.** After a re-answer
  moved the plain peer to another port of its address, a second registration before the new port
  sent anything installed an empty latch, and the old socket's stragglers could take it, locking the
  new stream out by SSRC. The bar now carries until a source latches or the party moves back to the
  barred address, and is dropped when the re-answer changes the peer's SRTP key, which the old
  transport's stragglers cannot authenticate under.
- **A repeated answer no longer empties the SRTP bridge's latch.** A registration that kept the peer
  and its key installed a fresh latch that had forgotten the learned stream, so a stranger that sent
  first afterwards was adopted as the reply destination. The learned source and SSRC now carry into
  the new latch, and are dropped when the peer's SRTP key changes.
- **A held DTLS caller gets its actor back after a failed re-offer.** When a call held for a split
  was re-offered, the answer moved it onto the decoding DTLS caller twin, and that install failed,
  the rebuild looked for the retained DTLS leg on the callee's endpoint. It found none there, so the
  call was left with no media path. The rebuild now reads each party's keying, so it takes the
  caller's own association and keeps it (RFC 3711 §3.3.1).

## [1.5.0] — 2026-12-14

### Added

- **DTLS-SRTP on both legs.** A DTLS caller toward a DTLS callee (browser to browser) is terminated
  on both legs: the engine offers the callee DTLS-SRTP under its own `a=fingerprint`, runs one
  association with each party under one certificate (RFC 5764 §3, RFC 8842 §5.1), authenticates
  each against that party's own fingerprint (RFC 5763 §5), and re-keys every packet from one party's
  SRTP keys to the other's (RFC 3711). Media opens only once both handshakes are done. Recording, X3
  and transcoding work; a `sendonly` re-offer and an ICE restart keep both associations, and a
  renegotiation of one leg no longer touches the other leg's gate. A split
  (`secure-dtls-both-split-unsupported`) and a conference seat (`secure-dtls-both-seat-unsupported`)
  are refused by name, bundled video is declined, and `checkpoint` refuses the call like every DTLS
  kind. Every call with DTLS on both legs resolves to this decoding path; a byte-relaying variant is
  not built yet.

### Changed

- **A DTLS offerer is terminated by default.** An `offer` from a DTLS caller with no
  `transport_protocol` and no `dtls` directive used to relay the caller's DTLS toward the callee
  untouched. That never carried media, because the datapath drops DTLS on a relayed flow (RFC 7983
  demux), so the pass-through is gone and such an offer now terminates DTLS on both legs.
  `dtls: off`, a plain transport and an SDES transport keep their existing behaviour. A naming of
  `UDP/TLS/RTP/SAVPF` toward a DTLS caller, previously refused (`secure-offerer-unsupported`), is
  carried the same way.

### Fixed

- **A new `a=tls-id` runs a new DTLS handshake.** A re-offer or answer that changed a party's
  `a=tls-id` on the same certificate and roles kept the old DTLS session and its SRTP keys, while the
  party had started a new association (RFC 8842 §3.1, §5.5), so media stopped behind an `ok`. The
  negotiated tls-ids are now part of the association's identity on a two-party call's DTLS legs
  (a DTLS caller, a DTLS callee, or both) and on a data-only association, so a phone call that
  borrows a data-only association keeps it.
- **A replaced association's handshake keys nothing.** A handshake still running when a re-offer
  replaced its association could complete after the answer built the call's new media actor and key
  it, so the actor sent toward that party under keys the party had left. A DTLS media install now
  retires every replaced association before it builds the actor, and a retired handshake can no
  longer deliver its key.
- **A missing `a=setup` takes the RFC 4145 §4.1 default.** An answer without `a=setup` is
  `passive`, but the engine took the server role too, so both sides waited for a ClientHello and the
  call never keyed; it is now the client. A callee's re-offer without `a=setup` is `active`, but the
  engine kept the role it had, so both sides could start the handshake; it now answers it as the
  server.
- **A failed install keeps the associations it kept.** A re-answer that kept one party's DTLS
  association and then failed to install deregistered that association with the rest, so a retried
  answer waited for a handshake the party never repeats. Only the associations the install started
  are rolled back now, and a kept one stays whole: its plain RTP and RTCP flows too, which a retry
  re-points but never rebuilds.
- **A DTLS answer that picks no role is refused.** An answer with `a=setup:actpass` or
  `a=setup:holdconn` to the engine's DTLS offer, or to its re-offer toward a DTLS caller, was
  accepted with a role guessed for it, so no handshake ran. It is now refused before anything is
  installed (`secure-answer-unkeyable`, RFC 5763 §5, RFC 8842 §5.3).
- **A DTLS caller's answer to the callee's re-offer must multiplex RTCP.** On that reversed exchange
  the `a=rtcp-mux` check read the callee's re-offer, never the caller's answer, so a caller dropping
  `a=rtcp-mux` was accepted with its RTCP unkeyed. It is now refused (`secure-answerer-unsupported`, RFC 5764 §3).
- **A renegotiation that moves a passthrough peer to another port no longer loses its media to a
  straggler from the old port.** The re-answer drops the stale latch, but the replaced socket often
  keeps sending its old stream for a moment (a B2BUA tears its old media down only when its second
  re-INVITE completes). On the same address it passed the source gate and latched again, after which
  the new port's stream was refused as a new source with a new SSRC and the reply went to the old
  port, so the call went silent both ways for good. The source a move superseded is now refused until
  the endpoint has latched again, on the UDP datapath, in the SRTP bridge and in the XDP classifier.


## [1.4.1] — 2026-12-11

rustls moves to 0.23.48, staying on the ring crypto provider, and the soak harness stops reading the engine's hash-table fill as a leak. The control protocol is unchanged.

### Changed

- **rustls 0.23.48.** 0.23.47 and later deprecate rustls's ring crypto provider because ring has no
  post-quantum key exchange; every provider that has one is built on aws-lc-rs, a C library, so the
  engine stays on ring and allows the deprecation where it installs the provider. TLS key exchange
  (`turns:` and `wss://`) remains X25519, P-256 and P-384. Dependabot no longer holds rustls back.

### Fixed

- **The soak no longer reads hash-table fill as a leak.** The engine's per-call maps grow to their
  peak occupancy and stay there, so `allocated` at the drained checkpoints climbs and levels off,
  and a line through the whole window kept a slope from that fill for hours. The flatness criterion
  now also passes when the 95% upper bound through the later half of the checkpoints is under the
  bar; a steady leak still fails both. The report shows both lines, and a warm-up under 30 minutes
  prints a warning.

## [1.4.0] — 2026-12-10

A running recording can take another call's audio and let go of it again, for a warm transfer's consult inside a hold. A scoped controller's recording sources are now keyed in its scope. The control protocol gains `add_recording_source`, `remove_recording_source` and the `recording_source_removed` event; everything else on the wire is unchanged.

### Added

- **Add and remove sources on a running recording.** `add_recording_source` sums another call of the
  same client into a running decoded single-call recording (`wav` or `ogg_opus`) from that moment on,
  each direction of it (`ingress`, `egress`) into a chosen channel, with gaps as silence and the frame
  clamped once. While the recorded call's own parties are quiet, the engine runs the file on a wall
  clock, one frame per frame period, so the consult inside a hold is kept on the caller's timeline.
  `owner_egress: "mute"` records silence in place of what the recording's own call is sent while the
  source is on, for a hold prompt under a warm-transfer consult. `remove_recording_source` takes it off.
  Each removal is reported once by the new `recording_source_removed` event (`requested`,
  `source_ended`, `source_released`), and the recording goes on: unlike a start-time
  `additional_sources` entry, an added source never ends the recording. A re-offer on the source keeps
  it on. `node_info` lists `record_live_sources`. A recording with no added source is written exactly
  as before.

### Changed

- **rtc 0.21.3 and rcgen 0.14.12.** rcgen 0.14.11 started generating P-384 keys by default, which rtc-dtls 0.21.2 refused for its certificate; rtc-dtls 0.21.3 pins its DTLS certificate key to ECDSA P-256. rustls stays at 0.23.46: later releases deprecate the ring crypto provider, and the replacement is a C library.

### Fixed

- **A scoped controller's recording sources are keyed in its scope.** `start_recording` and
  `attach_ws_tee` passed `additional_sources` call ids through unkeyed, so a controller using
  [call scope](docs/control/json.md#call-scope) could not name its own scoped calls as sources, and a
  raw key holding U+001F slipped past the refusal every other `call_id` gets. Each source is now keyed
  in the frame's scope, the same as `call_id`.

## [1.3.1] — 2026-12-10

Clock fixes. On the XDP daemon a tick was 20 ms where the engine reads a second, so setup and media timeouts fired 50 times early and CDR durations read 50 times long; XDP now also ends a data-only call whose browser stops sending consent checks. On the UDP daemon the microsecond clock ran 50 times slow, so jitter, DLSR and forward-room sender report timestamps were wrong. A removed endpoint's port is free when `remove_endpoint` returns. The control protocol is unchanged.

### Fixed

- **The XDP backend's tick clock ran 50 times fast.** `Datapath::now_ticks` and `last_activity` counted
  20 ms per tick, but the engine reads a tick as one second: the daemon passes `--media-timeout-secs`,
  the held, setup and forward-room timeouts straight in as ticks, a CDR's `duration_s` is a tick
  difference, and the liveness sweeps compare against `*_secs`. On the XDP daemon setup and media
  timeouts therefore fired 50 times early (30 s read as 0.6 s) and CDR durations read 50 times long.
  The tick is now one second, as on the UDP backend; `now_micros` stays the real microsecond clock.
  The XDP responder also stamped its last validated check in microseconds and folded it into
  `last_activity` beside ticks, so a leg with any check never looked idle; it stamps ticks now.

- **The XDP backend counts RFC 7675 consent on an ICE-lite leg.** `Datapath::ice_consent_tick` was
  implemented only by the UDP backend, so on XDP a data-only call (and its phone calls) with a silent
  browser ended only on DTLS loss or the media timeout, never with `association_lost` after
  `data_channel_liveness_timeout_secs`. The AF_XDP loop now stamps the tick of every check that passes
  MESSAGE-INTEGRITY from the validated source (a stranger's or a forged check never does), an ICE restart
  starts a fresh window, and the liveness sweep reads it, as on UDP. A fix rather than a feature: the
  1.1.0 behaviour was documented parity the second backend lacked.

- **The UDP daemon's microsecond clock ran 50 times slow, in whole-second steps.** `now_micros` and
  the arrival stamp on every redirected packet came from the tick clock times 20 ms, but the daemon
  advances that clock once a second. Interarrival jitter (RFC 3550 §6.4.1) on conference, forward-room
  and two-leg legs was therefore meaningless (a clean stream read as jittery), the DLSR in a report was
  50 times too small, a forward room's SR paired its NTP time with an RTP timestamp that advanced 50
  times slower, and the call-quality jitter, MOS inputs and capture timestamps inherited the coarse
  clock. The daemon (and the xdp daemon's UDP fallback) now stamps real monotonic microseconds, the
  way the XDP backend does. The tick clock, and every test, stay on the logical clock.

- **`remove_endpoint` returns with the socket closed, as it says.** The UDP backend promised a removed
  endpoint's socket was closed on return so a range port is re-bindable at once (a same-port HA restore
  on the same host, port churn under a range), but a send in flight holds a clone of the socket (`send`
  across its `emit`, a relay thread through the upgrade of its route's weak reference), and the port
  stayed bound for as long as that send ran, milliseconds under CPU contention. The removal now waits
  for the other holders, bounded at 200 ms so a send blocked on a full buffer cannot wedge it. The
  per-packet path is untouched.

## [1.3.0] — 2026-12-08

A bridged party keeps the payload-type numbers it agreed: with `receiver_formats` the engine presents each party its own numbers and the relay and SRTP bridges carry every packet on them (RFC 3264 §8.3.2). A TURN credential can be bound to one call (`turn_tag`), a WebRTC floor channel carries its RFC 8864 parameters, and a leg receiving several sources on one stream reports and records each apart. `--max-control-rps` defaults to 5000, and `serde_json` moves to 1.0.157 for three advisories. The control protocol gains two optional profile fields and the refusals `payload-type-map-needs-termination` and `payload-type-map-unavailable`; `offer_far` no longer refuses a renumbered answer (`renumbered-near-codec`, `renumbered-payload-types`), it translates it.

### Added

- **A bridged party can be kept on the payload-type numbers it agreed (`receiver_formats`).** RFC 3264
  §8.3.2 holds a number agreed for a format steady for the session, but the SDP a bridge hands one party
  carried the other party's numbers. A new optional `profile.receiver_formats` (a list of
  `{payload_type, encoding, clock_rate, channels}`; `channels` defaults to 1) on `offer`, `answer` and
  `reoffer` names the formats the party the command's SDP is delivered to has already agreed, by its own
  numbers. The engine presents it those: a format it agreed (matched by encoding without regard to case,
  clock rate and channels, a telephone-event per clock rate) takes its number, and the `m=` list,
  `a=rtpmap`, `a=fmtp` and `a=rtcp-fb` follow; a format it never saw keeps its number when no agreed
  number holds it, else takes a free dynamic number (96 to 127) that no agreed number uses. Empty, the
  default, presents the SDP exactly as before, and the engine remembers where the two parties' numbers
  differ (kept in the HA checkpoint, absent from it when they do not). A malformed list is refused with
  its reason before anything is allocated. A native extension, the NG front-end has no key for it. The proto crate gains a
  field (`ProfileFlags::receiver_formats`), `AgreedFormat` and `validate_receiver_formats`: a minor bump.

- **A TURN credential can be bound to one call (`turn_tag`).** Under the default `own-media` peer
  policy any valid credential reaches every live media endpoint of the node, and a browser holds its
  credential by construction, so a credential issued for call A could relay into call B. A new
  optional `profile.turn_tag` (1 to 64 bytes of `[A-Za-z0-9._~-]`) on `offer`, `answer`, `reoffer`,
  `answer_local`, `offer_local` and `offer_far` names the call; the controller mints the credential
  `<unix-expiry>:tag.<turn_tag>`, at any time, and an allocation made with it is call-bound for life
  (even when it allocates before the call exists) and reaches that call's endpoints only
  (CreatePermission and ChannelBind 403 toward any other IP, every relayed packet to or from any other
  `(IP, port)` dropped and counted `peer_denied`), follows the call's endpoints as legs change, and
  relays nothing once the call ends, never falling back to node-wide. One tag names one call
  (`turn-tag-in-use`); `turn-tag-invalid`, `turn-tag-mismatch` and `turn-tag-unsupported` (any other
  verb that takes a profile) refuse the rest. A credential without the `tag.` id prefix keeps
  the node-wide behaviour, so existing controllers are unchanged. A call bound to a tag is refused by
  `checkpoint`, and the NG front-end has no key for it. A tag is single-use: once a call that held it ends, no call under another call-id can claim it for `--turn-tag-retention` (`turn_tag_retention`, `SIPHON_RTP_TURN_TAG_RETENTION`, default 24 h), so a credential minted for one call never reaches another; the claim binds the exact call the command acted on (a call-id deleted and made again meanwhile is answered `call-replaced`), and binding, unbinding and endpoint release are atomic per call. New series
  `siphon_rtp_turn_allocations_total{binding="call|node"}`. The proto crate gains a field
  (`ProfileFlags::turn_tag`) and `is_valid_turn_tag`: a minor bump.

- **Floor parameters on a WebRTC floor data channel (RFC 8864, feature `webrtc_floor_dcsa`).**
  TS 24.380 §14 defines `mc_queueing` / `mc_priority` only as `a=fmtp:MCPTT` on a UDP floor section,
  which a browser seat does not have, so a controller could not rank or queue its floor requests.
  `forward_join` now answers an `a=dcmap` for the floor label with the same mapping (RFC 8864 §6.4)
  and `a=dcsa:<id> fmtp:<token> <floor_fmtp>`, `forward_offer` writes the pair (stream id 1, the odd
  id of the DTLS server) and `forward_answer` takes an answer that repeats it. A mapped stream is
  open once SCTP is, with no DATA_CHANNEL_OPEN (`DataChannelHost::negotiate_channel`); a
  DATA_CHANNEL_OPEN on it is ignored and counted. Other mappings and a floor mapping with
  `max-retr` / `max-time` are left out of the answer (declined, §6.5), and an offer with no
  `a=dcmap` is answered as before. The subprotocol `MCPTT` / `MCVideo` is an unregistered local
  value (§5.1.4, §9.1). `answer_local` and the two-party `offer` / `answer` keep the DCEP path.

### Changed

- **`--max-control-rps` now defaults to 5000 requests a second, up from 200.** The cap is per
  connection, and SIPhon drives an engine over a single connection at three requests per basic
  anchored call (`offer`, `answer`, `delete`), so the old default refused a node's calls past about
  66 a second. 5000 carries about 1600 anchored calls a second; a flood held at the cap costs under
  one core of control work. Set `--max-control-rps` (or `max_control_rps:`) explicitly to keep a
  lower cap.

### Fixed

- **A leg that receives several sources on one stream reports and records each source apart.** RTP
  allows several SSRCs in one session (RFC 3550 §8), for instance a SIPREC recorder fed both parties
  on one `m=` line, and the engine kept one sequence space for the whole leg. Packets of a second
  SSRC read as a wrap or a gap in the first, so the end-of-call record showed one source, nothing
  dropped, and a loss of tens of percent with a MOS near 1. Expected, lost, extended highest sequence
  and interarrival jitter are now kept per SSRC (RFC 3550 §6.4.1, A.1, A.3, A.8; a new source is on
  probation until it sends two in sequence). The leg's `ssrc`, `lost`, `loss_percent` and `jitter_ms`
  describe the source that carried the most packets, so a one-source leg reports what it always did.
  The CDR leg line gains `sources`, `source_detail` (`ssrc:received:lost:loss_percent:jitter_ms` per
  source, primary first) and `ignored_source_packets`. At most 8 sources per stream are tracked, a
  source quiet for 30 s makes room for a new one, and packets of a source past the cap are ignored and
  counted. The same stream recorded as decoded audio (a recording or a WebSocket tee, on a transcoding,
  local or relayed leg) wrote every packet one after another through one decoder, so a 29 s call gave a
  56 s choppy file. Once a source comes back after another was heard, each SSRC gets its own decoder and
  the sources are mixed on the RTP timeline (each placed by its timestamps from where its first packet
  arrived), so the recording is as long as the call. A frame a source sends again in a later packet
  (`max-red`) is mixed once. A plain SSRC change keeps the one decoder. A recording of a leg carried
  through a crypto bridge still decodes its taps one packet after another.
- **A bridge no longer hands a party the other party's payload-type numbers once the controller names
  the ones it agreed.** A caller that agreed `101 telephone-event` was re-INVITEd with the phone's `96`,
  and a transcoded caller was answered on the number the other party answered, which a strict endpoint
  answers with a 488 or by dropping the media. With `receiver_formats` set, `offer`, `answer` and
  `reoffer` present each party its own numbers (RFC 3264 §8.3.2), and the codec and event numbers the
  call stores for the caller are the ones it was shown. The relay carries each party's numbers too:
  while the two parties number a format differently the call is held in the userspace relay (never on
  kernel forwarding), every packet leaves on the number its receiver expects with the marker bit
  kept, and the SDES and DTLS bridges do the same on the plaintext between decrypt and encrypt. A
  transcoded call already stamps its own numbers. An SRTP association that runs end to end between the
  parties cannot be carried on another number (the payload type is authenticated), so `offer`,
  `answer` and `reoffer` refuse it with `payload-type-map-needs-termination`. When a later
  presentation makes the numbers agree the call returns to the kernel path. A crypto bridge a
  `ws_split` held and released carries its translation again. A call grown by `offer_far` is
  relayed on each party's numbers too: a far party that answers the caller's codec or event stream
  on other numbers, and an `offer_local` caller whose answer renumbered a format, are carried
  instead of refused (`renumbered-near-codec`, `renumbered-payload-types`), and `receiver_formats`
  on `offer_far` presents the far party its agreed numbers. `several-formats-answered` stays: the
  caller may send any format it answered.

- **A connection over its control rate cap is now logged.** Refused requests were only counted in
  `siphon_rtp_control_rate_limited_total`, so a controller hitting the cap saw calls fail with
  nothing in the engine log. The first refusal in each one-second window now logs one warning per
  connection, naming the cap; a flood does not become a log flood.

### Security

- **`serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659).** Parsing a
  `Value` from untrusted input could overflow the stack, a `RawValue` read from a map skipped JSON
  validation, and a `bool` map key could produce a non-UTF-8 error message. The control protocol
  parses JSON from its controller with it; bumped to the fixed patch release in every lockfile.

## [1.2.0] — 2026-12-04

EVS can now be offered, answered and transcoded, behind the `evs` cargo feature (off by default). A phone call on a data-only association reports its app leg's media in the CDR, `query` and `media_started`. AMR, conference seats and cross-codec rooms decode a frame sent again in a later packet once. The control protocol is unchanged.

### Added

- **EVS encoder and transcoding (`evs` cargo feature, off by default).** The engine now offers,
  answers and transcodes EVS: G.711 and AMR-WB to and from EVS, an EVS conference seat, and prompts,
  echo, noise suppression, echo cancellation and WebSocket takeover on an EVS leg. The encoder is the
  TS 26.442 encoder, bit-exact against the TS 26.444 encoder sequences, and writes both payload
  formats of TS 26.445 Annex A. It is built from the peer's `a=fmtp`: `br-recv` / `br`, `bw-recv` /
  `bw`, `dtx`, `ch-aw-recv`, `hf-only`, `cmr` and `evs-mode-switch` with `mode-set` all bound what is
  sent, starting at 13.2 kbit/s (12.65 kbit/s in the AMR-WB IO mode). A peer's codec mode request
  steers the rate sent back to it, clamped to what it accepts. EVS is a `codec-transcode` target
  (payload type 127, `br=5.9-128;bw=nb-fb;max-red=0`), is listed in `node_info` codecs, and an answer
  returns the offer's shared parameters with `-send` and `-recv` swapped and `max-red=0` (the engine
  sends no redundant frames). The low end of a `bw` range is kept as a floor, where the reference
  encoder treats `bw` as a ceiling only. A frame a peer sends again in a later packet (`max-red`) is
  decoded once. `record_call` on an EVS call stays a relay with a decoded copy beside it. Without
  the feature nothing changes.

### Fixed

- **A phone call on a data-only association reports its app leg's media.** The leg borrows the
  data-only call's endpoint, so its CDR packet and byte counters and `query` read 0, and its
  `media_started` never fired. The call's media actor now counts what the leg carries, on both
  `side: near` and `side: far`, and the CDR, `query` and `media_started` read that, including the
  counts of a call ended by `association_lost`. The data-only call's own counters stay the
  endpoint's and include the phone call's media (documented in the control reference). A refused
  redirect of the borrowed endpoint during install leaves the data-only call whole, now covered on
  both sides.
- **The engine's command dispatch future is boxed.** Deep control paths no longer exhaust a 2 MiB
  stack: a debug build gave every awaiting call site its own 24 KB copy, and a test awaiting a dozen
  commands sat within 4 KB of the default test-thread stack.
- **A frame a peer sends again in a later packet is decoded once for AMR, AMR-WB, and on conference
  seats and cross-codec room sources.** A peer with `max-red` above 0 (RFC 4867 §4.3.2, §8.1)
  repeats earlier frames in a later packet that has a new sequence number, which the jitter buffer
  cannot tell apart, so every repeat was decoded a second time: audio doubled up and the decoder
  state ran ahead of the stream. AMR and AMR-WB now skip a frame whose RTP timestamp (packet
  timestamp plus frame index times 20 ms) an earlier packet already carried, in both payload
  formats (interleaving is not supported and is refused at negotiation). Conference seats hand the
  packet timestamp through the jitter path, and forwarding rooms hand it to the decoder of a
  cross-codec source and of the room codec, so EVS gets the same treatment there as on the two-leg
  pipeline. A packet that holds nothing new plays no tick, sends nothing, leaves no sequence gap
  for the receivers, and counts in the new `repeated` transcode statistic instead of as a drop. The
  audio left after skipped repeats is stamped at its own time, not the packet's. The CMR of a
  packet whose frames are all repeats still counts (RFC 4867 §4.3.1). A new SSRC restarts the
  repeat check on seats, the two-leg pipeline and the tees (`Decoder::restart_repeat_tracking`).
  Codecs without a hook decode as before.

- **The soak always churns for a full drain interval between two checkpoints.** The checkpoint timer
  ran on a fixed grid, so under load a slow checkpoint left no calls between it and the next one and
  the flatness verdict rested on readings with nothing in between. The wait now counts from the
  moment calls resume, and the scheduled checkpoint counts and plan validation allow for a
  checkpoint's own duration.

## [1.1.0] — 2026-12-03

General WebRTC data channels: a data-only call, phone calls riding its association in both directions, limits in config and association_lost when the peer goes away. The TURN server's quotas and lifetimes are configurable. The control protocol only gains fields and events, so 1.0 controllers keep working.

### Fixed

- **A busy X3 delivery connection no longer sends keepalives.** The keepalive timer ran on a fixed
  period whether or not PDUs were flowing, so a long interception had a nil-CID keepalive in the middle
  of its content. A PDU written now restarts the idle period (TS 103 221-2 §5.2.7).
- **Removing an `--ice-full` endpoint no longer leaves its forward-only mark behind.** The userspace
  datapath records which endpoints a full ICE agent owns (so its own responder stays quiet there), and
  `remove_endpoint` cleared every other per-endpoint ICE map but not that one. Endpoint ids are never
  reused, so it was one entry per ICE call for the life of the process. The XDP backend already
  cleared its equivalent.

### Changed

- **`conference_seat` and `attach_ws_split` wait for a DTLS leg's handshake instead of refusing.** A
  browser connects some time after the SDP exchange, so a controller that seated (or split) a
  DTLS-SRTP call right after answering was refused with "handshake has not completed". The command now
  waits up to 5 s for the key (RFC 5764: the SRTP keys come out of the handshake), on a signal the
  DTLS bridge publishes when a key lands, and refuses with the same reason only if it has not arrived.
  Only that command waits; a call deleted meanwhile answers `unknown call`.
- **`siphon-rtp-loadgen --soak` judges `allocated` at drained checkpoints.** Which calls are up swings
  `allocated` by about a megabyte at a hundred calls, so the slope through readings taken under load
  has a standard error of about 1.8 KB/min over four hours against a 1 KiB/min bar, and the 1.0.0 run
  passed or failed on noise (+1788 B/min, standard error 1819, no per-call leak in the heap profile).
  Every `--soak-drain-interval` (default 10 min) the soak now pauses new calls, lets the live ones
  finish, waits for 0 live calls and every registry at 0 (a checkpoint that cannot drain fails the run
  and names what was left), and reads `allocated`. "Allocated flat" passes only when the one-sided 95%
  upper bound of the slope through the checkpoints after the warm-up is at or under
  `--soak-max-slope`, with at least 4 checkpoints. The slope under load stays in the report as
  information only. The JSON report keeps every field and adds `checkpoint_fit`,
  `allocated_slope_upper_bound`, `checkpoint_samples`, `checkpoint_failures` and `plan.drain_interval_seconds`;
  checkpoint readings are samples with phase `checkpoint`.

### Added

- **Per-leg data channel limits are configuration, and are advertised.** `data_channel_max_message_size`
  (default 65536, 1024 to 16 MiB), `data_channel_max_messages_per_second` (10000) and
  `data_channel_burst` (2000) are config keys, `--data-channel-*` flags and `SIPHON_RTP_DATA_CHANNEL_*`
  variables (flag or key, then variable, then default); zero or out of range refuses the start. The
  message size is the `a=max-message-size` of every data channel SDP the engine writes (RFC 8841 §6.1),
  where it was the constant 65536. `siphon_rtp_data_channel_closed_total{reason}`,
  `siphon_rtp_data_channel_messages_total{direction}` and `siphon_rtp_data_channel_bytes_total{direction}`
  count what the channels do.
- **A data channel association whose peer is gone ends, with `association_lost` on every channel.** The
  SCTP stack sends no heartbeats, so the engine uses the transport's signals: the peer's DTLS
  `close_notify`, a fatal alert or an unreadable record (RFC 5246 §7.2.1, RFC 6347 §4.1), and, on an
  ICE-lite leg, no consent check from the validated source for `data_channel_liveness_timeout_secs`
  (default 30, RFC 7675 §5.1; the `--ice-full` agent applies it to its selected pair). Each channel is
  reported `data_channel_closed` once, a phone call on the association ends (`association_lost`,
  `media_timeout`), and the data-only call ends with a `media_timeout` and frees its port and DTLS
  association. `Datapath::ice_consent_tick` is new (default `None`); the XDP backend does not count
  consent yet. `DtlsSession` reports the peer's `close_notify` (`DtlsEvent::PeerClosed`) and can send
  its own (`DtlsSession::close`).

- **A phone call on a data-only association: `association` on `offer` and `answer`.** The WebRTC side
  of a phone call rides the transport of the app's data-only call (RFC 8841): its audio is a bundled
  `m=audio` added to that session by re-offer (RFC 8843), keyed from the association's first
  handshake (RFC 5764 §4.2), with no second endpoint and no second handshake, and the channels carry
  on. The phone call is an ordinary call whose near leg borrows the data-only call's endpoint and whose
  media actor owns the association's media while it lives. `offer` with `association {call_id,
  from_tag, side: "near"}` takes the app's session re-offer (the data-only call answers its
  `m=application`, restarting ICE if the credentials changed) and returns the offer for the far party,
  plain, SDES or a DTLS-terminated leg, transcoded when the codecs differ; the far party's `answer`
  returns the session answer, the sections in the order the app offered them. `offer` again on the
  phone call is a re-offer of that side (direction honoured, RFC 3264 §8.4). An ICE restart in the
  session re-offer keeps the audio and the association, and the audio follows a restart or a later
  nomination, under the lite responder and `--ice-full`. `delete` of the phone call frees the m-line
  for the next call (the same mid and port) and the app's late `reoffer` with the audio `a=inactive`
  is answered inactive on it; `delete` of the data-only call ends the phone call (`call_summary`
  reason `association_lost`) and closes every channel. Refusals are named and relayable verbatim:
  `association-not-found`, `association-not-data-only`, `dtls-association-unkeyed`,
  `dtls-association-pending`, `association-busy` (one phone call at a time),
  `association-offer-pending`, `association-sdp-invalid`, `association-dtls-changed`,
  `association-audio-not-bundled`, `association-audio-changed`, `association-profile`,
  `association-lost`; every offer on the session is atomic (the phone call takes its half first, so a
  refused one leaves the data-only call's ICE as it was), a failed install never deregisters the
  data-only call's association, and a disabled audio section (port 0) stays disabled; a bare re-offer adding audio is now
  `data-only-audio-needs-association` (it was `data-only-audio-add-pending`). The leg is gated as
  the data-only call is, never by the far party's `symmetric` or `subnet-source`. `node_info` lists
  `data_only_association`.

  The side `far` rings the app: the desk's offer (one audio section, a plain, SDES or DTLS desk) is
  answered with the **session re-offer** for the app, the data-only call's `m=application` unchanged
  (same mid, port and ICE credentials; `a=setup:actpass` with the unchanged fingerprint and `a=tls-id`, RFC 8842 §5.5)
  plus a bundled `m=audio` that recycles the m-line an earlier call freed (RFC 3264 §8.2) or takes a
  new mid, all live mids in one `a=group:BUNDLE` (RFC 8843); the app's answer to `answer` completes the
  call and returns the desk's answer. An answer with new ICE credentials (the app's edge restarted ICE,
  RFC 8445 §9) is adopted and keeps the association, under the lite responder and `--ice-full`; an
  answer declining the audio (port 0) ends the call `association-audio-rejected`; an answer on another
  certificate, `a=tls-id` or role is refused `association-dtls-changed` before anything moves. The
  session offer is outstanding until answered, so an app re-offer meanwhile is
  `association-offer-pending`. `offer` again on the call with the desk's SDP `a=inactive` is the
  server-side hang-up: the session re-offer with that audio inactive on the same port and mid. Further
  tokens: `association-side-changed`, `association-no-offer-pending`, `association-audio-rejected`;
  `association-side-unsupported` is gone. The media path honours `sendonly`, `recvonly` and `inactive` on a phone call that rides an association, on both sides (RFC 3264 §5.1, §8.4); RTCP still flows in every direction. A phone call whose answer cannot be installed keeps its reservation until it is answered again or deleted. `checkpoint` and `conference_seat` of a phone call on an
  association are refused `association-call`. `node_info` lists `data_only_association_ring`.

- **Data-only calls: a WebRTC data channel and no audio (RFC 8841).** `answer_local` takes an offer
  whose only section is `m=application <port> UDP/DTLS/SCTP webrtc-datachannel` and answers it with
  the engine's own ICE (the lite responder, or the full agent under `--ice-full`), fingerprint, the
  `a=setup` that completes the offerer's (RFC 8842 §5.3), `a=sctp-port:5000`, `a=max-message-size`
  and `a=end-of-candidates`, in a bundle of the one mid. The call has no media pipeline: a transport
  endpoint, its ICE and the DTLS association SCTP rides on, whose channels are the general ones
  (`data_channel_*`, `send_data_channel`, `open_data_channel`). The handshake may negotiate no
  `use_srtp` (RFC 5764 §4.1.1): such an association is logged `dtls-association-unkeyed`, and audio
  can only ever join one that is keyed, since the SRTP keys come from the first handshake's exporter
  (§4.2). `offer_local` with `transport_protocol: "UDP/DTLS/SCTP"` offers the same section
  (`actpass`, an `a=tls-id`, `use_srtp` offered) and the peer's `answer` completes it. A `reoffer`
  with the same credentials and fingerprint changes nothing; new `a=ice-ufrag` / `a=ice-pwd` is an ICE
  restart answered with fresh local credentials that keeps the association and its channels (RFC 8445
  §9, RFC 8842 §5.5), under the lite responder and under `--ice-full`; a changed fingerprint or
  `a=tls-id` is a new association and every channel closes `association_lost`; a later nomination of
  another pair moves where the association sends. A data-only SDP given to `offer`, `answer`,
  `conference_join`, `forward_join` or another verb that relays or mixes audio is refused with
  `data-only-offer-not-relayable`, and a re-offer that adds an `m=audio` with
  `data-only-audio-needs-association` (audio joins through `association`, below). The SCTP packet size is bounded so
  that every DTLS record carrying SCTP stays within about 1200 octets (RFC 8261 §5; it was 1228).
  `node_info` lists `data_only_calls`. The peer's `a=max-message-size` bounds what the engine sends
  (RFC 8841 §6.1), a re-offer with `a=sctp-port:0` closes the SCTP association and keeps the DTLS one,
  an offer without `a=sctp-port` or on a port other than 5000 is refused by name, the answer bundles
  only what the offer bundled, and a replacement association on an `--ice-full` leg starts from the
  pair already selected.

- **General WebRTC data channels on a two-party call's DTLS leg.** Any channel whose label is not the
  floor's (`mcptt-floor`, or the profile's `floor_channel_label`, which keeps `rtcp_app` exactly) is
  raised as `data_channel_open {call_id, from_tag, label, stream_id, protocol}`,
  `data_channel_message {.., binary, payload}` (UTF-8 text for an RFC 8831 string message, base64 for a
  binary one) and `data_channel_closed {.., reason}` (`peer`, `overflow`, `rate`, `too_large`,
  `association_lost`, `local`; exactly once per channel, RFC 8831 §6.7). New owner-only verbs
  `send_data_channel` (by `label` or `stream_id`; refusals are the tokens `not_open`, `too_large` and
  `congested`) and `open_data_channel` (answers the `stream_id`, even for a DTLS client and odd for a
  server, RFC 8832 §6; the open event follows the peer's ACK). The events use a queue of their own per
  controller, 512 events, that never sheds: a message it cannot hold closes that channel with
  `overflow` after every earlier message was delivered, so signalling is never lost silently, which
  neither the ordinary queue (64, sheds) nor the `rtcp_app` queue (sheds the oldest) can promise. A
  call's deletion or a lost association reports each open channel `association_lost`, and a channel
  whose events a dying control connection took off the queue without writing is closed with
  `overflow` instead of resumed with a gap; a peer reset of a channel we opened before its ACK
  now reports it closed too. `node_info`
  lists `data_channels`. A forwarding room's seat is unchanged.

- **The built-in TURN server's quotas and lifetime cap are configurable.**
  `--turn-max-allocations-per-credential` (default 16), `--turn-max-allocations` (node total) and
  `--turn-max-allocations-per-client` (per source IP, canonical form) each refuse the next allocation
  with 486 (RFC 8656 §7.2), counted `reason="quota"`; `--turn-max-lifetime` (default 3600, at least
  the 600 s RFC default) and `--turn-max-bytes-per-allocation` complete the set. Each is a flag, a
  `turn_max_*` config key and a `SIPHON_RTP_TURN_MAX_*` variable; zero or a lifetime under 600 refuses
  the start. An allocation that would relay past the byte cap is now ended (it was only the one
  datagram dropped before, leaving a dead allocation on its quota slot), counted
  `reason="byte_cap"`. A Refresh signed with an expired REST credential was already refused with 401;
  a test now pins that no allocation outlives its credential by more than one lifetime.

- **Data channel host groundwork (`siphon-rtp-dtls`, no control or SDP change yet).** The DTLS
  handshake now tells a keyed association (`use_srtp` negotiated, RFC 5764 §4.1.2) from a keyless one
  (the peer sent no `use_srtp`, RFC 5764 §4.1.1): `DtlsSession::with_keying_policy(.., KeyingPolicy::Optional)`
  completes with `DtlsEvent::EstablishedUnkeyed` and `is_keyed()` stays false, so a later "add audio"
  can be refused because SRTP keys only ever come from the first handshake's exporter. A negotiated
  profile the secure leg cannot do stays an error, and every existing media leg still refuses a
  keyless handshake with `UnsupportedProfile`. `DataChannelHost` gains `close_channel` (an RFC 6525
  outgoing SSN reset, RFC 8831 §6.7) and `DataChannelEvent::ChannelClosed { stream_id, label, reason }`,
  raised once per channel for a local close, a peer reset, a limit, or loss of the association (before
  `Lost`); a stream id is reusable only after both directions reset. A DATA_CHANNEL_OPEN on the
  host's own stream-id parity is refused (RFC 8832 §6), and `DataChannelLimits` (message size,
  messages per second, burst) are host config: an oversize or over-rate peer has its channel closed
  and counted. The rate is a token bucket driven by the caller's clock. Previously a peer reset of any
  one stream ended the whole association, because the SCTP stack reports both with one event.

## [1.0.1] — 2026-12-01

The SIPREC fork records each tapped party as its own stream. EVS decode below is an opt-in build feature; no released binary or image enables it.

### Added

- **EVS decode (`evs` cargo feature, off by default).** A pure-Rust port of the TS 26.442 fixed-point
  decoder, bit-exact against the TS 26.444 decoder sequences (MODE1, the bandwidth extensions, MODE2
  and AMR-WB IO), reading both RTP payload formats of TS 26.445 Annex A (compact and header-full) and
  the EVS fmtp. EVS is decode-only in this release: an EVS to EVS call relays unchanged, and recordings,
  `record_call` and WS tees decode it, while anything that needs an EVS encoder (transcode, echo,
  `play_media`, WS takeover, conference seats) is refused with a reason.

### Fixed

- **SIPREC fork sends one RTP stream per tapped leg.** `subscribe_request` with several `from_tags`
  offered one `m=` line and `subscribe_answer` teed every leg out of that one endpoint to one
  address, so a recorder got both parties interleaved as two SSRCs on one stream. It now allocates
  one send-only endpoint per tag and offers one `m=` per tag in `from_tags` order, each with its
  leg's codec (RFC 7866 §7.1.1). `subscribe_answer` maps `m=` i to leg i, a port-0 `m=` declines
  that leg (RFC 3264 §6), and a different `m=` count is refused with nothing installed. Answering
  the same SDP twice is now a no-op instead of an error. `unsubscribe` and call teardown release
  every endpoint.

## [1.0.0] — 2026-12-01

siphon-rtp is no longer experimental. The release candidate ran a 4 hour soak with 100 concurrent
calls churning over relay, Opus and AMR-WB transcode, SDES transcrypt, SDES to plain, conferencing and
DTLS to plain: 47,745 calls, every registry back to zero, no failed call or frame. jemalloc
`allocated` moved +1.8 KB/min with a standard error of 1.8 KB/min, so no slope we can tell from zero,
and a heap profile of what stayed after the drain (0.7 MiB) is hash-table capacity bounded by the peak
number of live calls, not per-call objects. What is known not to work yet is listed under Known limits
in the README.

### Added

- **`siphon-rtp-loadgen --soak`: a leak soak for the release gate (development tool).** Holds N
  concurrent calls for hours, each a full offer, answer, real media and delete, over plain relay,
  G.711 to Opus (and AMR-WB with `--features amr`) transcode, SDES-SRTP transcrypt and SDES to plain,
  conference rooms with seats leaving and rejoining, and a DTLS-SRTP caller with a real handshake.
  It samples jemalloc `allocated`, every per-call registry and the descriptor table, then drains
  and exits non-zero unless every registry is back to 0, `allocated` is flat (least-squares slope
  under a threshold), and no call or frame failed. Adds read-only leak probes
  (`MediaRegistry::call_count`/`route_count`, `SrtpBridge::flow_count`/`latched_count`) and puts the
  media actor's decode-failure and payload-refusal counts on `DirectionQuality`. A phone cannot see
  frames the engine drops before numbering its egress stream, so the soak also judges the engine's
  own counters and frames sent against frames delivered end to end.

- **A browser is served on a local or takeover leg without `--ice-full`.** `answer_local` (an IVR,
  an announcement, voicemail) and an `answer_local` with `ws_uri` stripped ICE from the answer to an
  ICE-offering browser, which rejects it, or refused the takeover with `ws-takeover-ice-unsupported`.
  The ICE-lite responder now serves both: the answer carries `a=ice-lite` with the engine's
  credentials and host candidates. Those legs are `Redirect`, so the datapath's latch gates nothing
  on their egress (RFC 8445 §12.1.1); the media actor and the WebSocket bridge follow the source the
  datapath publishes for a nominating check instead (`watch_ice_validated`, as the DTLS bridge
  does). Egress is withheld until a check validates a source, goes there and not to the signalled
  `c=`, and follows a later nomination. A DTLS-SRTP browser's handshake goes to the validated
  source. With `--ice-full` the full agent runs as before. The takeover refusal remains only for an
  offer that carries no ICE credentials.

- **A DTLS-SRTP party bridged to an SDES-SRTP one is held, split and seated.** A browser to desk
  phone call (either direction) can now take music on hold, prompts, an `attach_ws_split` bot and a
  conference seat; they were refused with `secure-transcrypt-hold-unsupported` and
  `secure-transcrypt-seat-unsupported`. A hold hands the media actor the SDES party's leg and the DTLS
  key as they are, so each party keeps one SSRC, a contiguous sequence and its own SRTP/SRTCP
  state across the hand-over and the release (RFC 3711 §3.3.1). A seat takes one party's leg into the
  room and releases the other. Both tokens are gone.

### Changed

- **1.0.0 compatibility promise.** The JSON control protocol, the NG front-end, the CLI and the config
  schema do not break before 2.0.0; minor releases only add to them. In the Rust API of the library
  crates, a new field on a `Command` variant or a `pub` struct can still arrive in a minor release, so
  pin the exact version if you embed `siphon-rtp-proto` (see VERSIONING.md).
- The README and the docs site carry the SIPhon brand (header, logo, favicon, palette, bundled fonts).

### Fixed

- **The live-call table no longer ratchets memory up under churn.** Each slot of the engine's call
  table held a whole call (about 3.6 KB) inline, and a table shard never gives capacity back, so every
  time a shard met a new peak of live calls it kept one more step of whole-call slots for good. A long
  soak read that as roughly 15 bytes per call that never came back, at a flat number of live calls.
  Calls are now held behind a pointer, so a slot is the call-id and one pointer (32 bytes).
- **The soak's allocator self-check no longer refuses a working allocator.** It proved jemalloc was
  the global allocator by watching the process-wide `stats.allocated` grow by a 4 MiB probe, but that
  counter is net of frees on every thread, so memory freed elsewhere during the probe cancelled it out.
  It now reads the probing thread's own allocation counter, which only that thread moves.

## [0.30.3] — 2026-11-30

### Added

- **The TURN TCP and TLS listeners accept the PROXY protocol from trusted proxies.** For `turns:` on
  443 behind a TLS-terminating proxy, `--turn-proxy-protocol-from <CIDR>[,<CIDR>...]` (config
  `turn_proxy_protocol_from`, env `SIPHON_RTP_TURN_PROXY_PROTOCOL_FROM`) makes a connection from
  those networks open with a PROXY protocol v1 or v2 header, read before the TLS handshake, and the
  carried client address is the one the allocation 5-tuple, the nonce binding, the logs and the
  metrics use. A trusted source without a valid header is closed and counted
  `siphon_rtp_turn_refused_total{reason="proxy_protocol"}`; a header from any other source is never
  honoured, so a client cannot choose its own address. Each TCP or TLS connection is its own transport, so no two connections share an allocation
  whatever address they carry; connections awaiting a header are bounded; the TCP and TLS accept
  loops survive an accept error. The allocation and quota-refusal log lines are
  now `info` and carry the client address, transport and quota in force.

- **The built-in TURN server relays to the other nodes of a cluster (`--turn-cluster-peers`,
  `turn_cluster_peers`, `SIPHON_RTP_TURN_CLUSTER_PEERS`).** A deployment that publishes one TURNS
  name for every node can land a browser's allocation on a node that is not the one holding its
  call's media, and the default `own-media` peer policy refused that allocation with 403. A static
  list of `<IP or CIDR>[:<port-min>-<port-max>]` entries names the other nodes' media (an entry
  without a range takes `--port-min` / `--port-max`, and startup is refused when there is neither).
  Permission and ChannelBind accept an IP inside an entry; every relayed packet, both directions,
  must be a live own endpoint or lie inside an entry and its port range, and anything else is
  dropped and counted `peer_denied` (RFC 8656 §9, §21). Such a channel never uses the kernel fast
  path. Startup is fatal on a malformed entry, port 0, an inverted range, an unspecified, multicast
  or broadcast address, or a network wider than an IPv4 `/16` or IPv6 `/48`, and beside
  `--turn-peers denylist`. New counter `siphon_rtp_turn_cluster_relayed_packets_total{direction}`.

- **`sipload`, a SIP/UDP call generator in `siphon-rtp-loadgen`.** It registers, places and answers
  calls against a SIP front-end with digest auth and RFC 3261 retransmission timers, sends two-way RTP
  on every call and reports setup and BYE latency, failures by reason, packet loss, latency and jitter,
  for load and soak runs through a whole stack.

### Fixed

- **A wildcard-bound TURN UDP listener answers from the address the request reached.** It answered
  from whatever source the routing table preferred, so on a multi-homed host, a VIP or a secondary
  address the client saw the response come from the wrong address, discarded it and retransmitted
  until it gave up (RFC 8489 §6.3). The listener now learns each request's destination with
  `IP_PKTINFO` / `IPV6_RECVPKTINFO` and sends the response from it. A specifically bound listener is
  unchanged. The media relay sockets are not covered yet: bind media to a concrete address on such
  hosts.

- **STUN attributes after `MESSAGE-INTEGRITY` are ignored (security).** The HMAC covers only the
  bytes up to the integrity attribute, but the parser exposed attributes after it, so a captured
  authenticated request with extra attributes appended (e.g. `USE-CANDIDATE`, `PRIORITY`, TURN
  `LIFETIME` or `XOR-PEER-ADDRESS`) was acted on by the ICE-lite responder, the full ICE agent and the
  TURN server. RFC 8489 §14.5 and §14.7: everything after `MESSAGE-INTEGRITY` other than
  `MESSAGE-INTEGRITY-SHA256` and `FINGERPRINT`, and everything after `FINGERPRINT`, is dropped at
  parse time. MESSAGE-INTEGRITY verification uses the same boundary, a present `FINGERPRINT` must
  match its CRC-32 or the message is dropped (RFC 8489 §14.7), and a TURN Allocate without a
  `REQUESTED-TRANSPORT` is answered 400 instead of 442.
- **A locally answered call carries the engine's own `o=`.** `answer_local` wrote its answer by
  rewriting the offer, so the answer named the caller as its originator (same username, `sess-id` and
  `sess-version`, the caller's address under `replace: [origin]`). RFC 4566 §5.2 makes `o=` the
  originator of that description, which is the engine here, so the answer now has username `-`, a
  63-bit `sess-id` minted once per call and the advertised address. A re-answer and the answer to a
  `reoffer` on the same call keep the `sess-id` and raise the `sess-version` by one (RFC 3264 §8), and
  an `offer_local` call continues the session its offer opened. A conference or forwarding seat is
  answered with the room's own `o=` the same way. Relays keep the far party's `o=`.

- **Connectivity checks that reach an offered ICE leg before its answer are answered.** A browser
  checks as soon as it holds the engine's offer, which is before `answer`, and the far endpoint
  dropped every one of them unanswered (counted `packets_dropped`). The offer now arms the far
  endpoints with the credentials it advertised (RFC 8445 §7.3), under ice-lite and `--ice-full`
  alike. The phase is respond-only: authenticated checks are answered (or refused with 487 on a role
  conflict), and each source is remembered with the peer ufrag it claimed, but nothing is latched or
  nominated and nothing counts as activity, so an unanswered call still meets the setup timeout. At
  `answer` only the sources that claimed its ufrag are kept: the full agent starts with them in its
  checklist as peer-reflexive candidates and triggered checks queued (§7.3.1.3, §7.3.1.4), and
  ice-lite adopts the nominating one with its priority, so a later lower-priority nomination does not
  move it, and a consent check after a nomination keeps it. Checks authenticated under engine credentials a
  re-offer has since rotated count for nothing. An answer without ICE, or a delete, adopts nothing and clears
  the state. Why: the first check is all a relayed browser may get through, and a source the SDP never
  carried is only learnable from its check.

## [0.30.2] — 2026-11-29

### Added

- **An SDES-SRTP caller toward a DTLS-SRTP callee is bridged.** A desk phone (`RTP/SAVP`, RFC 4568)
  calling a browser (`UDP/TLS/RTP/SAVPF`, RFC 5764) was refused with `secure-offerer-unsupported`;
  `transport_protocol: UDP/TLS/RTP/SAVPF` on the offer now answers the phone's key with the engine's
  own and terminates the browser's DTLS association, the mirror of the DTLS-caller bridge. The
  bridge's plain side carries the phone's SRTP leg, or the media actor holds it when the call needs
  the decoded audio (`PipelineKind::DtlsTranscrypt` and `DtlsTranscryptMedia`). A phone that keeps
  RTCP on a port of its own is carried, the callee may sit behind ICE, and the same limits as the
  DTLS-caller bridge apply (video declined, hold, split and seat refused by name, a switch between
  the bridge and its twin refused before anything changes).

### Changed

- **The built-in TURN server relays only to this node's own media by default (`--turn-peers`,
  `turn_peers`, `SIPHON_RTP_TURN_PEERS`).** It used to allow every public peer, so one valid
  credential made the node a UDP relay and reflector for any host on the internet (RFC 8656 §21),
  and a browser holds a credential by construction. In the new default, `own-media`,
  CreatePermission and ChannelBind toward a peer whose IP does not host this node's media get 403
  Forbidden (RFC 8656 §9.2, §11.2, counted `siphon_rtp_turn_refused_total{reason="peer_denied"}`),
  and every relayed datagram, Send indication, ChannelData and peer to client, must reach or come
  from a live media endpoint, or it is dropped and counted. A permission names an IP only
  (RFC 8656 §9), so that per-packet check is what holds. **Behaviour change:** an operator who ran
  the built-in TURN server as a general-purpose relay sets `turn_peers: denylist` for the old
  behaviour (it logs a warning). `--turn-permit-private-peers` only widens the denylist, so it now
  needs `--turn-peers denylist` and is a fatal startup error beside `own-media`.
  A media socket bound to a wildcard address counts as the node's media on each address the engine
  advertises for it (and only there), so a `0.0.0.0` deployment is not locked out.
  Own-media covers the engine's bound and advertised media addresses only; server-reflexive and
  externally relayed candidates are deliberately not reachable through the built-in relay (RFC 8656
  §21).

## [0.30.1] — 2026-11-28

### Added

- **A DTLS-SRTP caller toward an SDES-SRTP callee is bridged.** A browser (`UDP/TLS/RTP/SAVPF`,
  RFC 5764) calling a desk phone that must stay on `RTP/SAVP` (RFC 4568) was refused with
  `secure-offerer-unsupported`; `transport_protocol: RTP/SAVP` on the offer now terminates the
  caller's DTLS and keys the callee with the engine's own `a=crypto`. The DTLS bridge's plain side
  carries the callee's SRTP leg (a second RFC 3711 transform per datagram, no allocation), or the
  media actor holds it when the call needs the decoded audio (`PipelineKind::DtlsOffererTranscrypt`
  and `DtlsOffererTranscryptMedia`). The callee's separate RTCP port is carried, the SDES leg keeps
  its rollover across a re-offer, and a changed fingerprint runs a new handshake under it. A hold
  or split and a conference seat are refused with `secure-transcrypt-hold-unsupported` and
  `secure-transcrypt-seat-unsupported`, and bundled video is declined; an SDES caller toward a DTLS
  callee stays refused.

- **`--relay-batch-window-us` (`relay_batch_window_us`): relay threads batch their wake-ups.** A
  relay thread whose last pass found only a few datagrams now waits this long (100 us by default)
  before looking again, so a busy thread serves many sockets per wake-up instead of being woken for
  every packet. An idle thread still blocks, and one that finds a full pass looks again at once, so
  a backlog drains at full speed. On a six-CPU relay carrying ~3,000 G.711 calls, engine CPU per
  relayed packet fell 4.5% and call setup on the shared CPUs stopped failing. A thread reads one
  datagram per socket per pass, so the window caps one socket at 10 000 packets/s at 100 us. `0`
  turns batching off.

- **`--relay-threads` (`relay_threads`): how many threads receive and relay media on the userspace
  datapath.** One per CPU the process may run on by default, so `taskset` or a cgroup cpuset narrows
  it. Zero is refused.

### Changed

- **The userspace relay receives on its own threads instead of a Tokio task per socket.** Each relay
  thread waits on a level-triggered epoll over its share of the media sockets, reads one datagram per
  readiness report and relays it before waiting again. A relayed packet no longer pays a task wake
  and reschedule, nor the empty `recvfrom` a read-until-`EAGAIN` loop needs, so it takes two kernel
  crossings instead of three, and a busy Tokio runtime no longer delays media. A forwarded packet
  that meets a full socket send buffer is dropped and counted rather than waited for: by the time
  there is room it is late. Sends the engine makes itself still wait. Tokio 1.54 is now the minimum.
- **A relayed packet no longer looks its endpoint up in shared maps.** The userspace relay keeps,
  per endpoint, what its flow needs (the flow, the ICE and TURN state, both latches, the out leg)
  and reads it again only after a control write changes either leg, where every packet used to take
  six map read locks shared by every receive task, plus a reference-count round trip on the backend.
  Engine CPU per relayed packet fell 7% (12.8 to 11.9 us) at 3,200 concurrent G.711 calls.

### Fixed

- **`--ice-full` no longer writes `a=ice-lite`.** The engine kept advertising lite in every SDP it
  originated while a full RFC 8445 agent ran on the leg, so a browser that read it took the controlling
  role against a "lite" peer (§6.1.1) and the engine's own agent, controlling as the offerer, contended
  with it. `a=ice-lite` is now written only for a leg the lite responder serves (RFC 8445 §5.1.1), in
  offers, answers, re-offers and the WebRTC seat offer. A full-agent dial-out seat now controls, as the
  offerer. A peer that gives ICE credentials but no
  candidates yet (trickle, RFC 8838) now gets the full agent too, which waits for a trickled or
  peer-reflexive candidate, so the SDP and the implementation on the leg agree. Such an agent
  fails after 30 s (the RFC 7675 consent expiry) if no candidate arrives and no check reveals one, and
  the call or seat is torn down like any other ICE failure. A re-answer with unchanged credentials keeps the
  running agent and what it learned, an ICE restart always replaces it (with a fresh deadline), and a
  removed seat's agent is unregistered with its endpoint instead of being polled for ever.
- **A full agent answered no connectivity check on a leg advertised at a different address than it is
  bound.** The agent knew the endpoint by its bound address while its host candidate carries the
  advertised one (a 1:1 NAT, an interface with an advertised override), so every inbound check matched
  no pair and no local candidate and was dropped without an answer, not even a 487. Nothing was ever
  selected, so media and DTLS never started. The agent now takes the endpoint to be its host candidate.
- **`ice: force` toward a callee no longer blackholes a caller that offered no ICE.** The engine mints
  ICE credentials for the call to present to the callee, and arming the caller's endpoints on that
  account put the datapath's layer-4 ICE gate on a leg that never sends a check, so every one of the
  caller's packets was dropped. A leg is now armed (and any responder from the offer cleared) only when
  its own party offered ICE, and the answer to a caller that offered none no longer carries ICE, the
  callee's included (RFC 8839 §4.2). The caller's leg uses the signalled-source gate. The same rule
  holds for a conference or forwarding participant that joins with `ice: force` without having
  offered ICE: it is answered without ICE and its media is not ICE-gated.
- **`detach_x3` no longer answers before the media actor has dropped the withdrawn warrant's taps.**
  The taps were removed by a `try_send` into the call's mailbox whose result was ignored, and the
  reply did not wait for the actor, so the actor could still deliver content to a withdrawn warrant
  after `detach_x3` returned `ok` (and under load a full mailbox lost the removal altogether). The
  removal, and the install of the remaining deliveries' taps, now wait for the actor to apply it;
  attach on a single-leg call does the same.

## [0.30.0] — 2026-11-27

### Added

- **`offer_local`: the engine makes its own offer for an INVITE that carries no SDP.** A carrier
  that sends a delayed offer (RFC 3261 §13.2.1) is answered anchored: `offer_local` binds the one leg
  toward the caller and returns the engine's SDP offer for the 2xx, and `answer` with the caller's
  answer from the ACK completes it, after which the call is an `answer_local` one (`play_media`,
  recording, a `ws_uri` takeover dialled at the answer, X3 single-leg taps, a re-answer, `offer_far`
  on a plain caller, `delete`). The offer is one audio stream: the codecs this build runs both ways,
  ordered by the codec flags, then telephone-event, as plain RTP, SDES-SRTP, DTLS-SRTP (`a=setup:actpass`)
  or ICE (full agent, the engine controlling), alone or DTLS over ICE. The answer must pick from the
  offered formats; a refused one (`codec-not-offered`, `answer-rejected`, `security-mismatch`,
  `sdes-no-acceptable-crypto`, `dtls-fingerprint-missing`, `dtls-setup-invalid`, `ice-no-candidates`,
  `rtcp-mux-not-accepted`, and more) is an error that leaves the call pending for the controller to
  delete. Until the answer nothing is sent and nothing received is forwarded or latched. An X3
  interception attached at the offer delivers from the answer on. Video is not offered. `checkpoint`
  is refused on a pending call. `node_info` lists `offer_local`.

### Fixed

- **A WebSocket takeover now honours the caller's direction.** `answer_local` with `ws_uri` (and
  `offer`, and `attach_ws_bridge`) answered a `sendonly` or `inactive` caller with the bot's audio and
  comfort idle all the same; the downlink is withheld now, as the local pipeline already did
  (RFC 3264 §6.1), and follows the caller's direction across a later hold or resume (`reoffer`, the
  answer to one, a re-pointed bridge). The same holds for the answer of an `offer_local` takeover.
- **A digit on a WebSocket takeover is no longer decoded as audio.** `answer_local` with `ws_uri` (and
  `offer`, `attach_ws_bridge`) fed RFC 4733 telephone-event packets to the codec's decoder, so a
  digit became a burst of bogus PCM for the server. Events are now demultiplexed before the audio
  path, their sequence numbers stepped over by the jitter buffer (a digit no longer costs about
  200 ms of concealment), and each press is reported to the server once as a `dtmf` control message,
  timed by the event stream's own clock. The shared RFC 4733 detector also stops counting a
  reordered End retransmission as a second press, and completes a press whose End was lost (when
  the next event starts, when audio resumes, or after 500 ms without an update), for every path
  that uses it; timestamps compare in serial arithmetic, so a reordered older packet never completes
  the open event and a sender whose timeline restarted is a new press. `DtmfDetector::on_packet`
  now returns every press the packet completed (the lost-End press of the previous event as well as
  its own), which the media pipeline and the conference report together.
- **A failed WebSocket dial no longer ends a replacement call, and a dial that returns for a call
  that is gone no longer takes over its replacement.** `answer_local` and `offer` with `ws_uri` tore
  the call down by its call-id after a failed dial, and a runtime attach or re-point of a bridge
  carried on after its dial without checking the call was still the one it began on, so a call-id
  deleted and created again meanwhile lost or was taken over by the stale command. The teardown and
  the setup that follows the dial now apply only to the call the command began on.
- **An end reason a consumer does not know no longer loses the whole event.** Every reason enum an
  event carries (`ws_split_ended`, `ws_tee_ended`, `ws_bridge_ended`, `play_finished`,
  `media_timeout`, `x3_ended`, `recording_finished`) gains an `Unknown` variant that an unrecognised
  reason string decodes to (`#[serde(other)]`). Before, a controller built against an older proto
  failed to decode the event, so a split left isolated or a bridge gone one-way was never reported.
  `#[non_exhaustive]` only ever covered a Rust `match`, never the wire. The engine never sends
  `unknown`.
- The `ws_split_ended` docs now say that `restored` arrives on the connection that sent the restore,
  with no `ws_split_started` before it, and that `attach_ws_split`'s `from_tag` does not choose a
  party (channel 0 is always the offerer).

### Added

- **The built-in TURN server exports metrics.** `siphon_rtp_turn_allocations{transport="udp|tcp|tls"}`
  (live allocations by the client's transport, back to 0 on delete or expiry),
  `siphon_rtp_turn_relayed_bytes_total{direction="client_to_peer|peer_to_client"}` and
  `siphon_rtp_turn_refused_total{reason="unauthorized|stale_nonce|quota|peer_denied"}` (401, 438, 486,
  and 403 plus every relayed packet dropped for a denied peer), on `/metrics` beside the engine's own
  series. The counters are atomics in `siphon-rtp-turn` (`Turn::metrics`), read at scrape time.
- **A TURN-only client can reach the engine's own media endpoints, and nothing else private.** The
  built-in TURN server used to refuse every loopback and private peer, so on a LAN deployment (or an
  RFC 1918 engine address behind 1:1 NAT) a relayed candidate could not reach the engine's media
  port. A peer IP the denylist refuses only as loopback or private is now accepted at CreatePermission
  and ChannelBind when the engine has a live media endpoint on it, and every relayed packet toward or
  from it is checked against the engine's live endpoints per `(IP, port)`: any other port, a relay
  socket, or a port a finished call released is dropped. Other private IPs, link-local, multicast and
  explicit denials stay 403 (RFC 8656 §21). `siphon-rtp-turn` takes the view as
  `TurnConfig::own_media_endpoints` (`OwnMediaEndpoints`); without it nothing changes.
- **The built-in TURN server reads its secret from a file.** `--turn-secret-file` (env
  `SIPHON_RTP_TURN_SECRET_FILE`, config key `turn_secret_file`) and `--turn-realm` (config key
  `turn_realm`; `SIPHON_RTP_TURN_REALM` keeps working) enable TURN on a deployment that keeps its
  secrets as files on a volume and cannot wrap the entrypoint in a shell. The file is trimmed and an
  empty or unreadable one is refused; a file together with `SIPHON_RTP_TURN_SECRET` is refused
  rather than preferring one. A realm without a secret, or a secret without a realm, now fails the
  start instead of silently leaving TURN off.

## [0.29.0] — 2026-11-26

### Added

- **A call on a crypto bridge can be held in the decoding actor and released back, with no re-INVITE.**
  `Srtp`, `SrtpOfferer`, `SrtpTranscrypt`, `Dtls` and `DtlsOfferer` calls move into the media actor
  (`PromotionReason::WsSplit`, engine-internal for now) with the same `SecureLeg`s (keys, rollover,
  replay windows, SRTCP index) and the DTLS association kept; each egress stream continues under the
  SSRC the bridge was sending with the next sequence number, and the bridge renumbers its flows to
  continue the actor's stream on release, so a receiver's SRTP estimate never slips (RFC 3711 §3.3.1).
  Taps (X3, tee, recording) ride along. A re-offer while held keeps the hold and the keys; a DTLS
  re-handshake releases it first. Refused with `ws-split-seated`, `ws-split-answer-local`,
  `ws-split-already-bridged` or `ws-split-not-answered`. The SRTP sender now refuses to send an
  `(SSRC, index)` it has already sent under a key (RFC 3711 §9.1), whoever relays the stream, and
  refuses to wrap the SRTCP index; bridge flows renumber a plain source whose sequence restarts or
  jumps, so that never becomes an outage. A renegotiation that repeats a key keeps the live SRTP leg
  (video, text and decoded SDES calls included) and re-keys only the side that changed, a leg that
  has to be rebuilt closes everything at or below its restored mark, and the sender's own record
  places a stream a flow no longer follows.
- **`attach_ws_split` / `detach_ws_split`: both legs of a live call on one duplex stereo WebSocket,
  the parties isolated from each other.** For live interpreting and coaching. Channel 0 is the
  offerer and channel 1 the answerer, both ways; each party is played only its own channel, on a
  20 ms clock (silence when the bot is quiet, one bounded second of queue per party, oldest dropped),
  encoded in its leg's own codec on the stream it was already receiving. Works on a plain relay, a
  transcoding call and every crypto bridge (SDES, SDES to SDES, DTLS-SRTP with or without ICE, either
  leg), with no re-INVITE and the same SSRC and contiguous sequence numbers across attach and detach.
  Recordings, a tee and SIPREC keep the parties' own voices; interception delivers what is on each
  wire (below). A re-offer is followed; a
  DTLS re-handshake is refused while split. `ws_split_started` / `ws_split_ended` (once, with a
  reason); once isolated, a call's parties hear each other again only after a `detach_ws_split` the
  controller sent has succeeded: not after the bot goes, a re-offer, a failure, a failover (a checkpoint
  carries the isolation, `restored`) or a delete.
  Refused with `ws-split-secondary-source`, `ws-split-sample-rate` and `ws-split-profile` besides the
  tokens above. `node_info` features gain `ws_split`.
- **X3 interception of a split call delivers what is on each wire.** The interception is not refused
  and keeps delivering through attach, detach, a re-offer, the bot going away, a restore (the
  warrant is attached again on the restored call) and a delete. While the call is split, `from_target`
  stays the target's own voice and `to_target` is what the target's leg is actually sent (the bot's
  audio, or the silence the playout clock sends when the bot is quiet or gone), taken from that leg's
  egress as sent; the other party's own voice, which the target no longer hears, is not delivered as
  audio the target heard. On detach `to_target` goes back to the other party's ingress, switched in
  the same step as the isolation, so no packet is delivered twice or skipped. Several warrants, on
  either party, each get their own side; the delivery connection's PDU sequence runs on unbroken.

## [0.28.1] — 2026-11-24

### Fixed

- **An `answer_local` caller now gets the far party's out-of-band H.264 parameter sets.** When the far
  answer carries `sprop-parameter-sets` (RFC 6184 §8.1, packetization mode 0 or 1) the caller's frozen
  answer cannot, so the engine holds the far video back for its first IDR and sends the SPS and PPS that
  IDR lacks just ahead of it, as single NAL unit packets under the two preceding sequence numbers (no
  renumbering, nothing to rewrite in reports), then returns the stream to the kernel path. In-band sets
  win over the SDP ones, and if no IDR arrives in about 2 seconds the stream is forwarded unchanged and
  the far party asked for one more keyframe. Packetization mode 2 keeps the old behaviour. The go-live
  keyframe request now also finds the far stream's SSRC while it rides the bridge.

- **A reconnecting controller no longer stops the SRTCP keys a live engine serves.**
  `restore_srtcp_indices` gated every key on the engine until the controller's next confirmed
  checkpoint, so a controller that restores its stored blob on each connection broke the floor and RTCP
  sealing of every live room on an engine that never restarted. A blob this same process exported is now
  a no-op (a plain `ok`, logged as "same engine, nothing to restore"): every checkpoint blob (now version
  2) carries an `origin_tag`, an HMAC under a per-process secret, and only a verifying tag counts. A
  blob that only names this engine's epoch, has no tag, or comes from another process still gates every
  key until the engine's own export is confirmed, as before, and re-restoring a blob already restored is
  a no-op too. The ledger's epoch and secret come from the operating system with no fallback: the
  daemon refuses to start without them, and an embedded engine gets a poisoned ledger that refuses every
  key and every seal. No nonce is repeated (RFC 7714 §8).

## [0.28.0] — 2026-11-23

### Changed

- **The daemon config file is YAML.** `--config` reads `.yaml` / `.yml` (the documented format, with
  `config.example.yaml` replacing `config.example.toml`); the parser is chosen by the extension and any
  other extension is refused. A `.toml` file is still read with the same keys, with a deprecation
  warning at startup naming the file and the `.yaml` path to move it to. Unknown keys are refused in
  both. Named interfaces are an `interface:` list in YAML. Adds `serde-saphyr` (safe-Rust
  YAML, the parser siphon-sip uses).

- **MSRV is 1.89** (was 1.88; the XDP crate was 1.80). `serde-saphyr` 2.x, the YAML config reader,
  needs it.

### Added

- **A hard cap on SRTCP send-index ledger entries.** `srtcp_ledger_max_entries` (config file) /
  `--srtcp-ledger-max-entries`, default 100000 (about 15 MB). At the cap a new key is refused, never an
  old one evicted (an evicted key would restart at index 0 and repeat AES-GCM nonces, RFC 7714 §8): the
  verb that carries it (`forward_join`, `forward_offer`, a dial-out, `offer`, `answer`, `answer_local`,
  `set_floor_keys`) fails with a "ledger is full" reason, an error is logged and
  `siphon_rtp_srtcp_ledger_install_refused_total` counts it. A key already held still installs, and a
  `restore_srtcp_indices` blob that would pass the cap is refused whole.

### Fixed

- **A WebSocket takeover bridge is registered before the live leg is redirected to it.** The bridge
  now owns the leg's route, with its source gate, before the `Redirect` lands, and `ws_bridge_started`
  is announced only once the redirect has succeeded. A refused redirect fails the verb, reports no
  lifecycle event and leaves the call relaying on its old path.

- **Audio relays and bridges are registered before their endpoints are redirected.** The SRTP and
  DTLS-SRTP bridges, the secure, secure-to-secure, DTLS and plain transcoding media pipelines, their
  restore from a checkpoint, and a restored floor stream installed the `Redirect` first. A datagram
  that reaches the dispatcher in that window finds no owner and is dropped. Each now registers first
  (its source gate and latch are part of the registered plan) and takes the registration back if the
  redirect cannot be installed.


## [0.27.0] — 2026-11-23

### Fixed

- **Restore tests no longer race a parallel ephemeral bind.** Tests that restore a call into a second
  engine re-bind the exact snapshot ports; with the default datapath those ports sit in the kernel
  ephemeral range, where a concurrent `bind(:0)` could take one between the delete and the restore
  (`EADDRINUSE`). Those tests now allocate from a reserved window below the ephemeral range.

- **Every rebuilt pipeline and WebSocket bridge on an intercepted call is tapped before it can send.** The
  WebSocket bridge of a `ws_uri` answer spawned its tasks before its leg's taps were set, so the first
  frame to the caller could leave untapped; the two-party upgrade of a relay to a processing actor took
  the taps off the old actor and put them back on the new one by control message after it was
  registered, so both actors could handle packets untapped in between; and the two-party processing
  promotion had no pre-registration tap at all. The bridge leg's taps are now set before either task
  spawns, the new actor is built tapped (`pretap_relay`) and the old actor keeps its taps until it stops
  (ETSI TS 103 221-2 §5.2). Tests drive the first packet into the registry before any carry can run.

- **A joined conference seat's interception stays owned across a controller reconnect.** A controller
  holding only seats that joined with `conference_join` had its identity reaped on disconnect, because
  a joined seat did not count as an owned call: on reconnect it resolved to a new client, so
  `detach_x3` on the seat was refused and the seat's `x3_loss` and `x3_ended` went to a channel nothing
  drained. The identity is now kept while it owns a joined seat or an interception on one and released
  when the last is gone, and the seat's owner is recorded as a client id rather than compared by event
  channel.

- **The scope-delete relay test no longer reads a stray packet.** After a delete the deleted call's
  phone keeps sending to the freed media port; on an ephemeral port a parallel bind could take it. The
  test now allocates from a reserved window below the ephemeral range.

- **A sendonly or inactive caller of a locally answered call is never sent RTP.** The single-leg
  pipeline was registered before its egress toward a caller that does not receive was withheld, so its
  first comfort-noise tick could send one frame toward a party that only sends (RFC 3264 §6.1). The
  pipeline now starts with that egress already withheld.

- **The first packets after a secure video bridge or a promotion are no longer dropped.** The secure and
  DTLS video bridges, relay and processing promotion, text and UDPTL installed their endpoint redirect
  before registering the handler, so a datagram arriving in between found no owner and was dropped.
  The handler is now registered first (its source gate travels with it) and unregistered if the
  redirect cannot be installed.

### Security

- **`url` 2.5.9 (RUSTSEC-2026-0592).** The transitive `url` dependency of the DTLS/SCTP stack could
  overflow the stack in `Url::origin()` on nested `blob:` URLs; bumped to the fixed patch release.

- **SRTCP GCM IVs could repeat.** The send index of an `AEAD_AES_128_GCM` SRTCP key (RFC 7714) was
  per seat, leg or room and restarted at 0 with its owner, while the IV is the salt XOR (SSRC, index)
  and resealed talker RTCP keeps the talker's SSRC. A seat leaving and rejoining with its key, one client
  key in two rooms, a floor and a media stream under one key, an unkeyed then rekeyed seat, and a standby
  rejoining after a failover could each seal two packets under one (key, SSRC, index): present since
  media SRTCP keys (0.21.0). Every send index now comes from one engine-wide ledger keyed by an HMAC
  fingerprint of the key material, drawn with one compare-and-swap per packet, never lowered and refused
  rather than wrapped at 2^31 - 1. A key is never dropped from the ledger unless the operator sets
  `srtcp_ledger_retention_secs` (only safe at or above the controller's key lifetime). Once a ledger
  checkpoint has been taken every counter has a lease a margin past it: the engine raises
  `srtcp_checkpoint_due` at half and refuses to seal at the lease until the next checkpoint, so a standby
  seeded from a checkpoint cannot be overtaken. Replay state and send counters are keyed by key material,
  not by MKI (a captured packet under an alias MKI is a replay; one key under two MKIs is refused). After a
  restart or a failover with no restored ledger, issue fresh keys.

### Added

- **`checkpoint_srtcp_indices`, `confirm_srtcp_indices` and `restore_srtcp_indices`.** Export the ledger and seed a standby from it
  (each counter a margin past the checkpoint, never lowering; a lease moves to a later checkpoint only when the controller confirms it stored it), the `srtcp_checkpoint_due` event,
  the `srtcp_ledger_retention_secs` setting, the `siphon_rtp_srtcp_ledger_entries` gauge and the
  `siphon_rtp_srtcp_lease_refused_total` counter, and `node_info` lists `srtcp_index_ledger`.
- **Video in `media: preserve` forwarding rooms.** A preserve room carries a seat's `m=video`
  (`RTP/SAVP[F]` or plain, no engine key, one payload type per room): the source's SRTP is fanned out
  byte for byte, video RTCP is hop by hop under the seat's media key (replay window per sender SSRC, one outgoing
  index shared with the audio), a source switch and a late joiner get one sealed PLI, NACKs are served
  from the stored SRTP, `key_mgmt` is written on the video section, and `node_info` lists
  `forward_video_preserve`.

- **Video through `answer_local` and `offer_far`.** With `video_relay: "anchor"` a plain RTP caller's `m=video` is answered up front on engine endpoints (one format, the first offered, the complement direction, so `sendrecv` stays `sendrecv`) and dropped until a far party answers; `offer_far` offers the far party the same formats, a far answer that keeps them relays video both ways and asks each sending party that accepts PLI for one keyframe, and one that does not declines the video alone. A secure, ICE or `ws_uri` caller is refused. `node_info` lists `answer_local_video`.

## [0.26.1] — 2026-11-21

### Fixed

- **X3 directions on a seated call follow the warrant's target.** A call whose callee was moved into a
  conference room with `conference_seat` (a REFER with Replaces adopting the far party) delivered the
  callee's voice as `from_target` and the room's stream toward it as `to_target`, both inverted: the
  room took the seated party as the target whatever `target_leg` said. The engine now records which
  party of the call was seated (kept across `conference_leave` and a later seat) and gives each
  delivery the directions its own `target_leg` fixes (TS 103 221-2 §5.2.6). A seat joined with
  `conference_join` is still the target.

## [0.26.0] — 2026-11-20

### Added

- **Several X3 deliveries on one call.** A call can be intercepted under more than one warrant, or by one
  warrant toward several Mediation Functions, or by one warrant under two Correlation IDs when two calls
  it covers are bridged onto one engine call. `attach_x3` with a new (`xid`, `delivery`,
  `correlation_id`) triple adds a delivery with its own connection, PDU sequence counter and
  `target_leg`; the same triple replaces only itself. `detach_x3` gained optional `xid`, `delivery` and
  `correlation_id` selectors (none: every delivery, as before; `xid`: that warrant's; the others narrow
  it; `delivery` or `correlation_id` without `xid` is refused), and `x3_ended` and `x3_loss` gained
  `xid`, `delivery` and `correlation_id`, always filled. Each ended delivery reports one `x3_ended`. All deliveries of a call are
  installed as one set on whatever carries the call (a re-offer, `conference_seat`, `offer_far`, a
  re-answer, a joined seat), so a carry never moves some and drops others, and the userspace hold goes
  when the last one does. `node_info` lists `x3_multi_delivery` on a node provisioned for X3.

- **A WebSocket-takeover call can be intercepted.** `attach_x3` was refused on a call whose audio goes
  to a `ws_uri` server. The server stands in for the callee, so `target_leg` applies as on an
  engine-answered call: with the caller as the target what it sent is `from_target` and what the engine
  sent it (the bot's audio and the comfort noise, in the clear, as sent) is `to_target`. Ingress is
  delivered after the source gate, the SRTP or DTLS-SRTP authentication and the latch accepted the
  packet, egress after the packet was encrypted successfully and before it is sent. The taps ride the
  leg's state, so a re-point keeps them. Taking an intercepted call over is no longer refused
  (`attach_ws_bridge` on a relay or an engine-answered call, a `ws_uri` on `answer_local`, `answer` or a
  re-answer of the same dialog), a refusal the target could have noticed: the interception follows the
  leg onto the bridge and back on `detach_ws_bridge`, on one connection, Correlation ID and sequence.
  The server ending the bridge leaves the interception attached until the call is deleted. `node_info`
  lists `x3_ws_takeover` on a node provisioned for X3.

### Fixed

- **An rtpengine NG `offer` on a live call renegotiates it instead of replacing it.** A proxy sends
  `offer` again for every re-INVITE (hold, resume, session refresh), and each one tore the call down
  (CDR reason `replaced`), moved the engine ports under both peers and ended an attached interception.
  An NG `offer` whose `from-tag` is the call's A tag, or its B tag once answered, is now a re-offer: the
  ports and the interception stay, and the NG `answer` completes it (reversed tags for B's). A refused
  re-offer (a codec change) and an unknown `from-tag` still replace the call. The JSON `offer` is
  unchanged.

- **An interception attached at the offer stayed attached and deaf when the answer named `ws_uri`.**
  That answer returned before the step that puts the taps onto the media path, so the session delivered
  nothing and never reported `x3_ended`. The answer now carries the taps onto the bridge.

- **A packet arriving while a media actor was being detached was lost.** The actor was told to stop
  before its routes were removed, so a packet queued in between went down with it. The routes are now
  removed first.

## [0.25.2] — 2026-11-20

### Fixed

- **A target merged into a conference room stays intercepted.** `conference_seat` was refused on a call
  with `attach_x3` attached, while the same merge works without a warrant, so the target could tell it
  was being intercepted, and its audio in the room was lost. The merge now goes through: the interception
  keeps its delivery connection, Correlation ID and PDU sequence, and the room delivers the seat as the
  target (what it sent as `from_target`, the stream the room sends it as `to_target`, never another
  seat's raw stream). The room's taps go on while the seat is still pending, so no packet the room
  handles is missed, and a room that cannot take them refuses the move with the call untouched.
  `attach_x3` / `detach_x3` are accepted on a seated call. A seat that joined with `conference_join` is
  intercepted by naming the room as `call_id` and the seat's tag as `from_tag`; it ends with `call_ended`
  when the seat leaves or the room stops. `conference_leave` on a seated call keeps the call's
  interception (a move between rooms must not end it). `node_info` lists `x3_conference_seat` on a node
  provisioned for X3.
- **An engine-answered call (`answer_local`) can be intercepted.** `attach_x3` was refused on a call with
  no second leg. The engine answering stands in for the callee, so `target_leg` applies as on two parties:
  with the caller as the target what it sent is `from_target` and what the engine sent it (the prompt,
  the comfort noise, in the clear and exactly as sent, never ciphertext) is `to_target`, and with the
  callee as the target the two mirror, before and after `offer_far`'s party answers. The egress tap sits where every egress datagram passes, only on a
  single-leg call, so a two-party call still delivers each packet once. The interception now survives
  `offer_far` (the two ingress taps go on when the far party answers; a refused answer or a far
  `delete` puts the single-party taps back) and a re-answer of the same dialog (same `call_id`,
  `from_tag` and owner), which used to end it with `detached` / `call_ended` while the target's content
  kept flowing; a `detach_x3` that lands during the re-answer is honoured, not lost. A ws_uri takeover and
  an echo call stay refused, and `echo` and `attach_ws_bridge` are refused on an intercepted call rather
  than leaving it attached and deaf. Behaviour change: `echo` was accepted on an intercepted two-party
  call and silenced its delivery, and is now refused there too. `node_info` lists
  `x3_single_leg` on a node provisioned for X3.
- **A transcode keeps the sender's media clock across discontinuous transmission and loss.** Each
  egress packet was stamped one frame after the last, so the stretches a sender leaves without packets
  (an AMR sender between talkspurts, a SID frame every 160 ms; a lost packet) vanished from the egress
  timeline: the receiver got a stream its timestamps called continuous at a fraction of the packet
  rate, and its jitter buffer ran dry over and over (choppy audio towards a G.711 peer). The gap in
  the ingress RTP clock is now carried into the egress clock, converted between the two clocks. A new
  SSRC, a timestamp behind the one due, or a jump of more than 10 s carries nothing.

## [0.25.1] — 2026-11-20

### Fixed

- **`attach_x3` is accepted on an offered call, before the callee answers.** It was refused until the
  second leg had answered, so a controller attaching when the warrant matched (at the INVITE) got an
  error and had to wait for the ACK, losing early media and the first packets. The delivery connection
  now opens at once and the taps go onto the media path the first answer installs; a `183` with SDP and
  the final answer share one connection, Correlation ID and sequence, and `target_leg: callee` is
  resolved at that answer. A call deleted unanswered ends the interception with `call_ended`. A call
  with no second leg at all is still refused. `node_info` lists `x3_attach_at_offer` on a node
  provisioned for X3.

## [0.25.0] — 2026-11-20

### Added

- **`forward_set_reception` switches what a seat of a forwarding room receives, per stream.** `audio` and
  `video` are required booleans on the new verb, a seat joins received, and it takes effect on the next
  packet. A seat's own media and its control stream (floor, `send_rtcp_app`, reports) are never gated, so an
  off seat can still be the source and still be told it was granted. Switching a stream back on rebases the
  seat's stream as at a source switch, and video waits for the source's next keyframe, which the room asks
  for. Withheld packets count as `reception_off_dropped` per seat and stream. `node_info` lists
  `forward_seat_reception`. Adding the `Command::ForwardSetReception` variant is a minor bump of
  `siphon-rtp-proto`.

### Fixed

- **An answer the engine writes no longer promises audio feedback it does not send.** A seat's,
  `answer_local`'s and a conference seat's answer echoed the offer's audio and text `a=rtcp-fb` lines,
  so a browser seat was answered `transport-cc` (and `nack`) on audio although the room sends Sender and
  Receiver Reports only. They are no longer answered there (RFC 4585 §4.2); a video section keeps the
  feedback the room serves.

- **A forwarding room sends a Receiver Report for a stream it did not send.** RFC 3550 §6.4 allows a Sender
  Report only when data packets were sent in the last report interval or the one before. The room sent an SR
  with a stalled count to a seat in a room with no source (and would have to an off stream). It now sends an
  RR from the same SSRC, still carrying the reception block about the seat's own media, and an SR again
  once packets flow.

## [0.24.0] — 2026-11-20

### Added

- **Video on a browser seat of a translating forwarding room.** A WebRTC seat (`UDP/TLS/RTP/SAVPF`) joined
  audio-only. Its `m=video`, when bundled with its audio (RFC 8843), is now answered on the seat's one
  ICE/DTLS transport: the room's payload type is chosen out of the several offered, only `nack`, `nack pli`
  and `ccm fir` are answered (never `transport-cc` or `goog-remb`, no `a=extmap`), and the answer's
  `a=group:BUNDLE` keeps the video mid (a declined video leaves the group). The video has no endpoint of
  its own: it is told from the audio by payload type after the seat's SRTP is removed, leaves under the
  seat's key, and its PLI, FIR, NACK resends and reports go out as SRTCP. `forward_offer` with
  `transport_protocol: UDP/TLS/RTP/SAVPF` and `profile.video` offers a bundled video section. A video
  section on a transport of its own, and SDES video, stay declined. `node_info` lists
  `forward_video_webrtc`.
- **A two-party relayed call can anchor its video stream.** `profile.video_relay` (`passthrough`, the
  default, `anchor` or `decline`) on `offer`, `answer` and `reoffer`. Anchored video gets an endpoint pair
  per leg (one under `a=rtcp-mux`), the gated latch of audio, relayed RTCP, and the parties' own
  `sendonly`/`recvonly`/`inactive` respected, so a door-station camera answered `recvonly` forwards one way.
  Codecs and payload numbers are the two parties' own; there is no video transcoding. A re-offer re-gates a
  moved address or direction and adds or frees the endpoints, a snapshot carries the stream (its own
  version, so an older standby refuses it), and `query`, the end-of-call record and
  `siphon_rtp_video_packets_total` / `siphon_rtp_video_bytes_total` count it. Plain RTP or SDES-SRTP per leg
  (`a=crypto` per video section, the engine's own key toward each secure party and the offered tag
  echoed; plain to SDES, SDES to plain and SDES to SDES, SRTCP per stream, rollover carried across a
  re-offer and in the snapshot, which has its own version for a secure stream), or DTLS-SRTP (RFC 5764) where
  the engine terminates one party's DTLS: bundled with the audio on its association (RFC 8843, told from the
  audio by payload type and SSRC, the answer keeping the group and mids), or on a second association of the
  video's own. Unbundled video with ICE, DTLS toward SDES and a stream that cannot be keyed are declined with
  the reason in `video_declined`; a DTLS call is not checkpointed, video included. Every verb that takes a
  profile but has no video stream to anchor (rooms, `answer_local`, `offer_far`, subscriptions,
  `attach_ws_bridge`) refuses the field instead of ignoring it, and a call carrying anchored video is not
  seated in a room. `node_info` lists `call_video_anchor`, `call_video_sdes` for SDES-SRTP video and
  `call_video_dtls` for DTLS-SRTP video. `siphon-rtp-proto` gains `ProfileFlags.video_relay` and `video`
  counters on `SessionStats` and `LegSummary`, a minor bump for Rust callers that construct them.

### Changed

- **A video room matches a later seat by H.264 sub-profile and level, not by the exact
  `profile-level-id`.** A device whose level differs from the room's, or that spells the same profile
  another way, joined audio-only. RFC 6184 §8.2.2 keeps the profile part of `profile-level-id`
  symmetric and lets the level part change, so now the spellings RFC 6184 §8.1 Table 5 gives one
  sub-profile are one, a seat at or above the room's level is answered at the room's level in its own
  spelling, a seat below it is seated only when it sends without receiving (every receiver decodes the
  lower levels), and `level-asymmetry-allowed=1` with `max-recv-level` lets a seat receive above its
  own level. A receiving seat below the room's level, another sub-profile or a malformed
  `profile-level-id` joins audio-only with the reason in `video_declined`, and a malformed
  `profile-level-id` in `video.fmtp` is refused. `node_info` lists `forward_video_h264`.

### Fixed

- **The userspace DTLS bridge reuses its crypto buffers** too, the SRTP bridge's pool: it allocated a `Vec`
  for every datagram it decrypted or encrypted.
- **The userspace SRTP bridge reuses its crypto buffers.** It allocated two `Vec`s for every datagram it
  decrypted or encrypted; the steady state now allocates nothing per packet.
- **A video stream the engine passes through keeps its own address.** Rewriting the session `c=` to
  the engine for the audio stream left a passed-through `m=video` with no connection line of its own,
  so the far party read the engine's address with the phone's own port (RFC 4566 §5.7). Such a section
  now carries the offerer's original `c=`.
- **The latch refresh sweep walks the text flows too.** It reprogrammed audio flows only, so a NATed
  peer's text kept going to its signalled address.
- **A re-offer from a moved caller re-gates its text stream.** The caller's audio address followed the
  re-offer but its text address did not, so the relay kept gating and aiming text at the old one.


- **Lawful-interception X3 delivery no longer ends at the first re-offer.** The taps lived in the
  media pipeline, so the answer to a hold, resume or session refresh dropped them and the delivery
  was reported ended with `call_ended` while the call went on. The interception now belongs to the
  call: its tap factory, delivery connection, Correlation ID and PDU sequence counter outlive every
  pipeline rebuild, and the taps are re-installed on the new path. `call_ended` is emitted only when
  the call is deleted.
- **Re-attaching X3 on a live interception delivered nothing.** The replaced session was stopped
  after the new taps were installed, which removed them. It is now stopped first.
- **The X3 PDU Timestamp tracks real time on every datapath.** It was derived from the datapath
  receive clock, which on the UDP-loopback backend advances 20 ms per wall second, so seven seconds
  of traffic were stamped within 140 ms. It is now the wall-clock interception time (TS 103 221-2
  §5.3).
- **X3 PDUs omit the optional Network Function ID and Interception Point ID when unset.** They were
  sent as zero-length attributes, which Wireshark's `li5g` shows as missing. Both are optional in
  TS 103 221-2, so nothing is written for an empty value.

## [0.23.0] — 2026-11-18

### Added

- **A source change in a video room starts every receiver on a keyframe.** H.264 is predictive, so a
  receiver handed the new source in the middle of a group of pictures showed nothing usable until the
  source's next IDR picture, and receivers' feedback was dropped. Now each receiver is held back until
  a packet begins an IDR slice (RFC 6184 §5.8), the new source is asked for one (an RTCP PLI, RFC 4585
  §6.3.1, then a FIR every 500 ms, RFC 5104 §4.3.1, in a compound with the source description), the
  source's last SPS and PPS are replayed as single NAL unit packets just before the IDR, and the room
  forwards anyway after 2 seconds. A PLI or FIR from a receiver is passed on to the source (one request
  a second for any number of receivers), and a Generic NACK (RFC 4585 §6.2.1) is answered from a fixed
  history of the source's last 256 packets, sent again under the sequence number it was lost under.
  Feedback is negotiated: an `RTP/AVPF` video offer is answered with the `a=rtcp-fb` types it lists
  that the room supports (`nack`, `nack pli`, `ccm fir`), an `RTP/AVP` offer with none, and
  `forward_offer` now offers `RTP/AVPF` with all three; a source is sent only what it accepted. The new
  `forward_keyframe` event (`conference_id`, `from_tag`, `latency_ms`, `timed_out`) tells the controller
  how the switch ended, once per change. `node_info` lists `forward_video_keyframe`; the seat counters
  and the leave log gain `pli_sent`, `fir_sent`, `keyframes_seen`, `video_dropped_awaiting_keyframe`,
  `nack_answered`, `nack_missed` and `keyframe_timeouts`. `siphon-rtp-proto` gains an event variant (the
  enum is non-exhaustive).

## [0.22.0] — 2026-11-17

### Added

- **Video in a translating forwarding room (3GPP TS 24.281 §6.2).** `profile.video` (`fmtp?`,
  `bandwidth_kbps?`) on `forward_join` and `forward_offer` carries a seat's `m=video` beside its audio
  and transmission control stream: one video stream per seat on an engine endpoint of its own, gated and
  latched like the audio, forwarded through a translator per receiver and stream (stable SSRC,
  continuous sequence, 90 kHz timestamps, each receiver's own payload type). Video is never transcoded:
  the first seat with video fixes the room's H.264 `packetization-mode` (0 or 1) and `profile-level-id`
  (or `video.fmtp` does), and a later seat must offer the same or joins audio-only. The answer is the
  complement of the offered direction (RFC 3264 §6.1): a `recvonly` seat is sent video and is never a
  source, a `sendonly` seat is sent none. `forward_set_source` moves audio and video together. The
  marker bit is the sender's and is never set at a switch (RFC 6184 §5.1). Plain RTP seats in a
  translate room only; SRTP, browser and preserve-room video is declined with a reason. The `ok` result
  of `forward_join` and `forward_answer` gains `streams` and `video_declined`, which is a minor bump of
  `siphon-rtp-proto` for Rust callers that construct it. `node_info` lists `forward_video`; the bench has
  `video_per_inbound_packet`. Keyframe requests are not acted on yet (see Unreleased).

## [0.21.0] — 2026-11-17

### Added

- **One recording or WebSocket tee fed by several calls (SIPREC).** `start_recording` and
  `attach_ws_tee` take `additional_sources: [{call_id, from_tag}]`, so a recorder that answers each
  recorded stream on a call of its own gets one file or one stream with a channel per source: 2 to 8
  sources, stereo for exactly two (left source 0, right source 1), a saturating mono mix otherwise,
  `wav` or `ogg_opus`. The sources share one 20 ms clock, so a source that starts late or goes quiet
  stays aligned instead of sliding. Sources are identified by `call_id`, so every stream may share
  one From-tag. One `recording_finished` or `ws_tee_ended` is emitted, naming source 0, and the
  recording or tee ends with `call_ended` when any source call is deleted (the file is complete
  before the event). Each source must be owned by the client and must be the audio its call
  received (`direction: ingress`; `caller` or `both` for a tee). `node_info` lists
  `record_multi_source` and `ws_tee_multi_source`. Adding a field to two command variants is a minor
  bump of `siphon-rtp-proto` for Rust callers that construct them.
- A recording on a call that answered a `sendonly` offer is covered by a test: it records what the
  sender sends and sends nothing back.
- **Media SRTCP keys for a `media: preserve` forwarding room.** 3GPP TS 33.180 §9.4.1 protects all
  RTCP, media RTCP included, hop by hop under each client's key (§9.4.2, §9.4.6; AEAD_AES_128_GCM,
  §9.4.8), while the media stays end to end (§5.2.1). A seat given `profile.media_srtcp_keys` (the
  `floor_keys` shape, at most two) or `set_floor_keys` with the new `stream: "audio"` (the default
  `floor` is left off the wire, so existing frames are unchanged) has its audio RTCP opened under its
  key: what does not authenticate is dropped and counted (`media_srtcp_refused`), what does is read like
  a translating room reads it, and its APP parts surface as `rtcp_app` events with stream `audio`. A
  keyed talker's RTCP is sealed again for each receiver under that receiver's own key; a receiver with
  no key is sent nothing of it, never plaintext (`media_srtcp_unkeyed_receiver`). A keyed receiver's RTCP
  is consumed. `send_rtcp_app` with `stream: "audio"` to a keyed seat is protected under its key. A seat
  without keys is forwarded exactly as before. The keys are refused in a translate room, a mixing room
  and on a two-party call. `node_info` lists `forward_preserve_media_srtcp`; the bench has
  `per_inbound_srtcp_preserve`.

### Fixed

- The preserve room end-to-end tests (`engine/tests/forward_preserve.rs`) were not part of the test
  build; they are now.

## [0.20.0] — 2026-11-17

### Added

- **MCVideo transmission control stream.** `m=application <rtcp port> udp MCVideo` (3GPP TS 24.581
  §4.3.3.1, table 4.3.3.1-1) is terminated like the MCPTT floor stream, on a forwarding-room seat and
  on a two-party call, and a `forward_offer` can offer it. `profile.transmission_control_formats`
  (`"MCPTT"`, `"MCVideo"`; default `["MCPTT"]`) picks which tokens are accepted: the answer echoes the
  offered token with `a=fmtp:<token> <floor_fmtp>`, and a control section whose token is not accepted
  is declined with port 0 and never passed through. A re-offer and an HA checkpoint keep the format the
  stream was set up with; an MCVideo checkpoint carries its own snapshot version (6, scoped 7), so a
  standby from before this release refuses it instead of restoring it as MCPTT. RTCP APP names and
  subtypes (`MCV0`, `MCV1`, `MCV2`) stay opaque to the engine, as for MCPTT. `node_info` lists
  `transmission_control`.
- `profile.floor_channel_label` names the browser data channel that carries floor or transmission
  control (default `mcptt-floor`).

### Fixed

- **A WebSocket bridge or tee whose peer stops reading now ends instead of stalling.** A write to a
  peer that reads nothing blocks once the socket's send buffer is full, and nothing bounded it: a
  takeover bridge stopped rendering audio to the caller and serving the engine's requests, a tee held
  its frames, and the controller was never told. Every write is now bounded (`WS_WRITE_TIMEOUT`, 5 s);
  past it the stream ends with `transport_error` in `ws_bridge_ended` / `ws_tee_ended`, so the
  controller can re-point, detach or hang up.
- **A control command no longer waits forever on a call's or a room's actor.** `play_media` (overlay),
  `stop_media`, `set_play_gain`, `play_dtmf`, the conference play verbs and the recording hand-overs
  asked the actor for an answer and awaited it with no bound. An actor that had ended while still
  registered (a room ends itself when its last participant leaves; any actor can panic) left the
  request in a queue the registry kept alive, so the answer never came and the control connection
  stopped with it. The actor now empties its mailbox however it ends, a panic included, and every
  such wait is bounded (`ACTOR_REPLY_TIMEOUT`, 2 s) and answered with an error past it.

## [0.19.1] — 2026-11-11

### Fixed

- **A `delete` on a recorded voice-bot call can no longer wedge the control plane.** A bot that
  stopped reading its WebSocket blocked the bridge's writes, so the bridge stopped reading its
  mailbox. A `delete` (or `stop_recording`) then queued a request to release the recording's taps
  and waited for the answer with no bound. When the bot finally closed, the bridge task ended, but
  the engine still held a sender into its mailbox, so the queued reply channel was never dropped and
  the wait never ended. Commands on a control connection were served one at a time, so every later
  command for every call timed out until the engine was restarted. Three changes:
  - the bridge drops whatever is still queued in its mailbox when it ends, and bounds its closing
    frame;
  - the engine bounds its requests to a bridge (`BRIDGE_REQUEST_TIMEOUT`, also for the re-point's
    tap hand-over) and its wait for a recording's writer (`WRITER_CLOSE_TIMEOUT`); past that the
    writer is left to finalize the file on its own (it is never aborted), and `recording_finished`
    still follows;
  - `delete` and `stop_recording` run in their call's own lane on the control connection, like a
    dialing command, so one call's slow teardown no longer holds up other calls' commands. Commands
    for the same call keep their order.

## [0.19.0] — 2026-11-02

### Added

- **`dtmf: "forward"` on `conference_join`, `conference_offer` and `conference_seat` makes the room regenerate
  that seat's RFC 4733 telephone-events toward every other seat; `conference_route` switches it live.** An
  owner app can drive an IVR on a merged call by sending digits into the conference. Each target gets the
  events in its own negotiated telephone-event payload type and clock, on its own egress stream (its SSRC,
  the next sequence number of its audio, a timestamp taken from its audio clock when the event starts and
  held for the whole event, the marker on the first packet, the three End packets). Packets are forwarded
  live as they arrive, so the tone lasts as long as the key is held. A seat with no telephone-event, a seat
  whose event clock is not its audio clock, a blocked, silenced, unkeyed or unresolved seat, and the source
  itself get nothing. The default `"events"` is the old behaviour: digits are only raised as `dtmf` events.
  `conference_route` takes an optional `dtmf`; absent, it leaves the seat's setting alone. Advertised in
  `node_info` as `conference_dtmf`. The wire change adds a field to three `Command` variants and one to
  `conference_route`, so it needs a minor release of `siphon-rtp-proto`.

### Fixed

- **A conference `dtmf` event reported the wrong `duration_ms` on a seat whose telephone-event clock is not
  8 kHz.** The duration was always divided by 8; an Opus seat at 48 kHz reported six times the real length.
  It now uses the seat's own event clock (RFC 4733 §2.3.5).
- **`conference_route` on a tag the room does not have answered `ok`.** The room's verdict was ignored; it
  is now the `no such conference or participant` error the verb already promised.

## [0.18.0] — 2026-11-01

### Added

- **`--turn-permit-private-peers` lets the built-in TURN server relay to loopback and private peers.** The
  default stays the anti-SSRF denylist (RFC 8656 §21); the flag lifts only the loopback and RFC 1918 /
  unique-local denials (link-local and multicast stay refused) for private labs and CI, and logs a warning
  at startup. Config key `turn_permit_private_peers`.

- **The TURN client is a daemon option: `--turn-client`, `--turn-client-secret-file`, `--turn-client-ttl`
  (and the matching config keys).** Until now it was reachable only through `Engine::with_turn_server`
  with one server and static credentials. `--turn-client turn:host[:port]` is repeatable, servers are
  raced inside one gathering window (a dead one costs the offer nothing), the first to allocate wins per
  endpoint and the others are deleted, hostnames resolve at startup. UDP, TCP or TLS to the
  server (see Changed). Credentials are the
  coturn `use-auth-secret` scheme, minted per allocation as `<unix expiry>:<node id>` with password
  `base64(HMAC-SHA1(secret, username))`; the username cannot change during an allocation (RFC 8656 §7.2),
  so the TTL has to outlive a call, and every new allocation gets a fresh one. It requires `--ice-full`
  and the daemon refuses to start without it: a lite agent advertises host candidates only (RFC 8445 §2.5)
  and only the full agent's checklist knows which remote candidates need a permission. `node_info` lists
  `turn_client` on a node configured this way.

- **`forward_offer` can offer a browser a seat (`node_info` feature `forward_offer_webrtc`).** With
  `profile.transport_protocol: "UDP/TLS/RTP/SAVPF"` the offer is a WebRTC one: DTLS-SRTP with the engine's
  fingerprint and `a=setup:actpass` (RFC 5763 §5), `a=ice-lite` with credentials and candidates minted
  for the seat (RFC 8445 §2.5, so the browser controls), `a=rtcp-mux`, and everything in one
  `a=group:BUNDLE` (RFC 8843). A profile with `floor_fmtp` carries the floor control as a bundled
  `m=application … UDP/DTLS/SCTP webrtc-datachannel` section (RFC 8841) in place of the UDP floor
  section. `forward_answer` then reads the browser's answer: it must be `UDP/TLS/RTP/SAVPF` with an
  `a=fingerprint` and an `active` or `passive` `a=setup` (the engine takes the complement as its DTLS
  role, RFC 5763 §5), and it seats the member `secure_pending` / `ice_pending` exactly as `forward_join`
  does, so nothing is forwarded until the handshake keys it and ICE validates the peer. The browser opens
  the `mcptt-floor` channel itself. A plain answer to a WebRTC offer, a DTLS answer to a plain one, an
  answer with no fingerprint and an `actpass` answer are refused and free the pending seat. A WebRTC
  offer on a `media: preserve` room is refused (the engine would have to terminate SRTP the room forwards
  end to end, 3GPP TS 33.180 §7.5.2 NOTE 3), as are `ice: remove` and a pinned `dtls` role.
  `conference_offer` stays plain `RTP/AVP`. `scripts/check-floor-channel-chrome.sh` now also drives this
  direction from headless Chrome.

### Changed

- **The TURN client reaches a server over TCP and TLS, not only UDP.** `--turn-client` accepts
  `turn:host?transport=tcp` and `turns:host` (default port 5349) beside `turn:host`; the leg from the
  server to peers stays UDP (RFC 8656 §3.1, REQUESTED-TRANSPORT 17). The engine owns one connection per
  allocation, framed with `siphon_rtp_stun::turn::stream_frame_len` (moved out of the in-tree server so
  both ends share it; ChannelData padded to four bytes, §12.5). A `turns:` server is verified against the
  hostname in the URI with the public web roots, or against `--turn-client-ca-file` for a private CA (a
  new flag and `turn_client_ca_file` key, replacing the roots; refused without a `turns:` server).
  `turns:` with `transport=udp` is TURN over DTLS and is refused, as is the old `turn:?transport=tls`
  spelling. A stream request is sent once and fails after `Ti` (RFC 8489 §6.2.1); the end of the stream
  fails the allocation and clears the relay. The gathering window for a stream server is 5 s (connect and
  handshake), its relayed candidate has its own foundation and a lower local preference than a UDP one.
  Datapath: `TurnRelay` gains a `carrier` (UDP socket or a bounded stream queue that sheds on full) and
  a trait method `Datapath::ingest_relayed` delivers what the server sends on the stream through the same
  ICE gate, source gate, latch and flows as a received datagram. The in-tree server does not delete an
  allocation when its client's connection closes: RFC 8656 does not require it (the 5-tuple identifies the
  allocation and it lives out its lifetime), so the client deletes explicitly on release.
  The `turn_client` config type changes: `servers` is a list of `TurnServer` (address plus transport) and
  the config carries an optional TLS client configuration.

### Fixed

- **An ICE-lite leg selects only the nominated pair.** The responder moved the media path on every
  authenticated Binding request, so a browser checking from each of its interfaces sent the DTLS
  handshake and the seat egress to whichever address checked last, often one the engine cannot reach,
  and logged "ICE selected a candidate pair" once per check. Per RFC 8445 §7.3.1.5 and §6.1.3.2 every
  valid check is still answered, but only one carrying `USE-CANDIDATE` selects a pair. With several
  nominations the highest `PRIORITY` wins (§8.1.1); a lower one never moves an established path, an
  equal or higher one may (RFC 5245 aggressive nomination keeps working). A peer that never nominates
  gets no path, and an ICE restart clears the stored nomination. Both the loopback and the XDP
  datapath share the decision.
- **A TURN allocation now carries relay-forwarded media and Data indications.** The `Forward` relay path
  sent media toward a peer behind the allocation straight to the peer, unwrapped (only `Datapath::send`
  framed it), and a peer's packets that arrived as Data indications, before ChannelBind completed or after
  it failed, were dropped. Forwarded media is now framed exactly like `send`: ChannelData for a bound peer,
  a Send indication for a permitted peer with no channel yet (RFC 8656 §11.1). A Data indication is
  unwrapped for a permitted peer and dropped for any other. The permitted peers are published to the
  datapath with the channels. The egress check is one relaxed atomic load when no allocation is installed.
- **A relayed ICE candidate now works end to end.** The agent was registered after gathering with no
  knowledge of the allocation, so the server's responses were fed to the checklist and the allocation was
  never refreshed and never got a permission. The allocation's server is now remembered per endpoint and
  attached to whichever agent registers (including after a re-offer). The relayed candidate also carries
  `raddr`/`rport` (RFC 8839 §5.1), and every endpoint release (call delete or reap, forward and conference
  seat release) now deletes the allocation (Refresh with lifetime 0) instead of leaving it to lapse on the
  server.

## [0.17.0] — 2026-10-31

### Security

- **Floor SRTCP master keys are wiped from memory when dropped.** `FloorMasterKey`, the derived GCM session
  salt, the expanded AES cipher, `FloorKey` (`siphon-rtp-proto`, which gains a `zeroize` dependency and a
  `Drop` impl, so its fields can no longer be moved out), the checkpoint's `FloorKeySnapshot` and the
  temporaries on the way in overwrite their secrets, so a key replaced past the two-key cap or a torn-down
  stream leaves nothing readable behind.

### Added

- **Forwarding rooms for push-to-talk group calls (`forward_join`, `forward_leave`,
  `forward_set_source`; `node_info` feature `forward_room`).** A room forwards one chosen source seat's
  RTP to every other seat through a per-receiver RTP translator (RFC 3550 §7), payload unchanged: no
  mixing, no jitter buffer, no media tick, up to 1000 seats. The first seat fixes the room codec
  (name, clock rate, channels and, for AMR, `octet-align`, which changes the payload layout, RFC 4867
  §4.4); it needs no encoder or decoder, so AMR-WB forwards without the `amr` feature. Each receiver
  keeps one SSRC with continuous sequence and timestamp across talker changes, the marker on the first
  packet of each run. Telephone-event is forwarded between seats that negotiated it at the same clock
  rate. Seat RTCP is consumed, never relayed, and each seat gets a Sender Report every 5 s. A seat is
  never freed for silence, because a listener sends nothing while others talk; the media-timeout sweep
  raises `forward_seat_inactive` once instead. The per-seat ingress chain (source gate, latch, SRTP,
  DTLS and ICE gates) is now shared with the mixing conference. Fan-out costs about 18 ns per
  forwarded packet, allocation-free (`benches/forward_fanout_bench.rs`, `docs/cookbook/forwarding.md`).
  A seat's answer drops the offer's `a=ssrc`, `a=msid` and `a=extmap` lines, as a conference seat's does,
  and names the SSRC the room forwards to the seat.

- **Dial-out, transcoding and a whole-room backstop for forwarding rooms (`forward_offer`,
  `forward_answer`; `node_info` features `forward_dialout`, `forward_transcode`; `--forward-room-idle-secs`).**
  `forward_offer` offers a pending seat to a member the room calls out to (the room's codec first with its
  format parameters, then the codecs the engine can transcode to it; every codec a room could carry for a
  new room; an anchored MCPTT floor section with `floor_fmtp`), and `forward_answer` seats it as
  `forward_join` does. A seat in another codec than the room's is no longer refused: the room decodes the
  source once per packet and encodes once per codec group, each seat getting its own SSRC, sequence and
  timestamps (AMR needs the `amr` feature, and the refusal names the build when it lacks it; the seat's
  packetization interval must be the room's). A room in which every seat has received nothing for
  `--forward-room-idle-secs` (default 3600, `0` off) is freed with one `media_timeout` per seat.
  `conference_offer` and `forward_offer` now refuse an id that names the other kind of room.
  A 100-seat room over two codec groups costs about 175 µs per inbound packet, allocation-free
  (`benches/forward_transcode_bench.rs`, `docs/cookbook/forwarding.md`).

- **MCPTT floor-control stream and RTCP APP on forwarding-room seats (`send_rtcp_app`, `rtcp_app`;
  `node_info` features `mcptt_floor`, `rtcp_app`).** An offered `m=application <port> udp MCPTT`
  section is anchored on its own engine endpoint instead of declined, and answered with
  `a=fmtp:MCPTT <profile.floor_fmtp>` verbatim (3GPP TS 24.380 §14.3.1; a line break in it refuses the
  join). Every RTCP APP packet read from the floor stream or out of a seat's audio RTCP becomes one
  `rtcp_app` event, in arrival order, and is never forwarded to another seat. The floor stream has no SSRC,
  so it is gated by the signalled source plus a learn-once latch (`docs/security-and-nat.md` Layer 5h);
  floor traffic counts as seat activity. `send_rtcp_app` builds the packet and sends it to one seat or
  to every seat but `except_from_tags`, and answers `ok` only after the datapath took it for every
  addressed seat. `rtcp_app` events travel in their own 4096-deep queue per controller that drops the
  oldest on overflow with an `error!` and counts it in the new `statistics.rtcp_app_dropped_total`
  (`siphon_rtp_rtcp_app_dropped_total` on `/metrics`; additive, absent from the wire when zero). The floor
  stream is plain: media control security (TS 24.380 §13) is not negotiated. A floor message costs about
  140 ns from the wire to its event, and a room-wide send to 500 seats about 3.5 µs, allocation-free
  (`benches/forward_floor_bench.rs`).

- **The MCPTT floor-control stream on two-party calls.** `offer`, `answer` and `answer_local` anchor an
  offered or answered `m=application <port> udp MCPTT` on an engine endpoint per party, with
  `a=fmtp:MCPTT <profile.floor_fmtp>` verbatim. The stream is terminated, never relayed between the
  parties: what a party sends arrives as `rtcp_app` with `call_id` and the leg's `from_tag`, and
  `send_rtcp_app` with `call_id` + `from_tag` sends to that leg (the leg's own SSRC when none is named).
  The endpoints are `Redirect`, so it works whatever carries the call's audio, and they are freed with
  the call and kept through a re-offer. APP parts in a party's audio RTCP are reported as `rtcp_app` on
  the audio stream wherever the userspace media pipeline terminates that RTCP, and the compound is still
  relayed unchanged. A call with a floor stream cannot be checkpointed.

- **MCPTT floor control over a WebRTC data channel, for a browser seat (`node_info` feature
  `webrtc_floor_channel`).** A browser cannot send RTCP APP, so `forward_join` and `answer_local` now answer an
  `m=application <port> UDP/DTLS/SCTP webrtc-datachannel` section (RFC 8841) that is bundled with a DTLS-SRTP
  audio section, on the audio's own port, and carry the floor on a channel the browser opens labelled
  `mcptt-floor`. SCTP (RFC 9260) and DCEP (RFC 8832) run inside the seat's existing DTLS association (RFC 8261,
  RFC 8831), so there is no new UDP ingress; the DTLS driver of the leg owns the association. One floor message
  is one binary message encoded as the RTCP APP packet itself, raised as the same `rtcp_app` event and sent by
  the same `send_rtcp_app` (`stream: "floor"`). TS 24.380 has no WebRTC binding: the convention is ours. A
  data channel on a non-DTLS leg or outside the bundle is declined. A browser caller toward a plain
  callee gets it on the two-party `offer` / `answer` pair too, with the section declined toward the callee. New dependencies `rtc-sctp` and `rtc-datachannel` (`docs/supply-chain.md`). About
  1.2 µs per message each way (`benches/floor_channel_bench.rs`, `docs/cookbook/forwarding.md`).

- **Audio `rtcp_app` on a kernel-relayed floor call.** A two-party call that carries an MCPTT floor stream and
  runs on the plain in-kernel relay now has its audio RTCP read by the engine: a client's APP packets arrive
  as `rtcp_app` with `stream: "audio"`, and the compound is relayed to the other party unchanged. RTP stays in
  the kernel. `ForwardRule` gains `rtcp_to_userspace` (the UDP backend and the XDP classifier hand an
  RTCP datagram to the redirect stream after the source gate and latch have admitted it; the eBPF flow value
  grows from 36 to 40 bytes), set only for a call with a floor stream; no new setting. A call without one is
  unchanged. About 55 ns per datagram, 125 ns with an APP packet (`benches/rtcp_relay_bench.rs`).

- **SRTCP with `AEAD_AES_128_GCM` (RFC 7714) in `siphon-rtp-srtp`, for MCPTT floor control.** New
  `srtcp_gcm::SrtcpGcmContext`: 16-octet tag before the `E|index` word, a 4-octet MKI after it, session key and
  salt from the RFC 3711 AES-CM PRF at rate 0, encrypted or authenticated-only (E=0) sending, and
  authenticated-only packets accepted on receive. A key set of at most two master keys is selected by MKI and
  replaced as a whole on rekey (the newest protects, the previous one still decrypts). Replay window recorded
  only after the tag verifies; the 31-bit send index never wraps and can be read and reseeded for an HA
  failover. Validated against the RFC 7714 section 17 vectors. New dependency `aes-gcm` 0.10.3 and its
  RustCrypto helpers (`docs/supply-chain.md`). About 240 ns protect and 150 ns unprotect per packet
  (`benches/srtp_bench.rs`).

- **The MCPTT floor stream is protected with AES-GCM SRTCP (`node_info` feature `floor_srtcp`).** A room seat
  or a two-party call leg keyed by `profile.floor_keys` (the offerer's from `offer`, the answerer's from
  `answer`, the only leg's from `answer_local`) or by the new `set_floor_keys` runs `AEAD_AES_128_GCM` SRTCP
  (RFC 7714; 3GPP TS 33.180 §9.4): TS 33.180 §9.4.1 requires RTCP protection between the UE and the server, so
  a keyed stream drops plaintext, an unknown MKI, a failed tag and a replay, counts them, and never raises an
  `rtcp_app` event from an unauthenticated datagram. The reply address latches only from an authenticated
  packet. Outbound floor control is always protected under the newest key. `set_floor_keys` replaces a seat or
  leg's key set (newest two kept) and answers `ok` after the owning actor applied it; the audio stream's RTCP
  never uses the floor keys. `key_mgmt` and `media: preserve` are still refused. Cost per packet is in
  `benches/forward_floor_bench.rs` (`floor_request_to_event_keyed`, `send_rtcp_app_room_wide_500_seats_keyed`).

- **Forwarding rooms with `media: preserve`, and `key_mgmt` passthrough (`node_info` feature `forward_preserve`).** End-to-end
  MCPTT SRTP (3GPP TS 33.180 §7.5.2 NOTE 3) authenticates the SSRC and sequence number, which the per-receiver translator
  rewrites. A preserve room forwards the talker's RTP and audio SRTCP byte for byte (RFC 3550 §7.1): no translator, no SRTP
  re-protect, no transcoding, no engine SR/RR/BYE, receivers' audio RTCP dropped and counted. Seats are `RTP/SAVP` without
  `a=crypto`; a seat offering `a=crypto` or DTLS-SRTP, a second codec or payload type, or the other media mode is refused.
  `profile.key_mgmt` is written as `a=key-mgmt` on the audio section of every SDP the engine produces; the offerer's line is
  never echoed, and `key_mgmt` is refused in a translate forwarding room (it sets up end-to-end SRTP that the translator breaks,
  RFC 3711 §3.3) and on a mixing conference seat; the two-party verbs refuse it beside engine-terminated SDES or
  DTLS-SRTP (RFC 4567 and RFC 4568 are alternative keying mechanisms for one stream). The engine cannot verify the SRTP tag in a preserve room: the source gate and the chosen
  source bound who may send (docs/security-and-nat.md). `floor_keys` and `set_floor_keys` are still refused.

- **Contract: floor keys, `key_mgmt` and `media: preserve` (`siphon-rtp-proto`).** `profile.floor_keys` (at most two `{mki, key, salt}`: AEAD_AES_128_GCM SRTCP master key and salt for floor control, 3GPP TS 33.180 §9.4.6/§9.4.8, `mki` the KFC-ID; key bytes are redacted from `Debug`), `profile.key_mgmt` (the controller's `a=key-mgmt` value, a passthrough like `floor_fmtp`), the `set_floor_keys` verb (replaces a seat's key set, newest two kept) and `media: translate|preserve` on `forward_join`/`forward_offer` (preserve forwards RTP and audio SRTCP byte for byte, because end-to-end SRTP needs the sender's SSRC kept, TS 33.180 §7.5.2 NOTE 3). All are optional on the wire. All of them are served by the engine (the entries below).

- **HA `checkpoint` and `restore` carry a call's MCPTT floor stream.** A two-party call with a floor stream
  used to be refused at `checkpoint`. The snapshot now holds each party's floor stream (port, signalled
  address, source gate, learned reply address, engine SSRC, `floor_fmtp`, SRTCP keys, outgoing index and the
  highest index received per key) and `restore` serves it again on the same port with the learn-once latch
  still pinned (no re-learning, RTPbleed). A keyed stream resumes its SRTCP index 2^16 past the checkpointed
  one so no index the primary sent is reused (RFC 7714 §9.4); an index with no room for that margin refuses
  the restore. A plain-relay floor call gets its `rtcp_to_userspace` rules and audio RTCP relay back. The
  record has its own `version` (4, or 5 with a scope), so an older standby refuses it. DTLS and data-channel
  floor calls are still refused. `SrtcpGcmContext` gains `received_indices` and `resume_received`. A
  re-offer that names no `floor_fmtp` keeps the one the stream was set up with.

- **Loss concealment and codec mode requests for cross-codec seats in a forwarding room.** When up to
  120 ms of a source's audio packets are lost (RFC 3550 §5.1 sequence gap, timestamps advanced by exactly
  the missing frames, no marker), the decoder fed by the source conceals one frame per missing packet and
  every transcoded receiver is sent it, so it hears a concealed frame with continuous sequence numbers and
  timestamps instead of a gap; seats sent the source's packets as they came still see the gap and conceal
  for themselves. A cross-codec AMR or AMR-WB seat's CMR (RFC 4867 §4.3.1) is now read from its own RTP and
  caps the mode encoded for it: codec groups are keyed by codec and mode ceiling, created on demand and
  dropped with their last seat, and a request outside the seat's `mode-set` is ignored. G.711 decoders
  built by the factory now conceal with ITU-T G.711 Appendix I waveform substitution (pitch replay, 20 %
  fade per 10 ms after the first, mute after 60 ms, cross-fade into the first good frame) instead of
  silence, which also applies to the jitter-buffer concealment of a transcoded call. AMR-NB conceals lost and
  damaged frames per 3GPP TS 26.091, bit-exact against the TS 26.073 reference decoder (lag, LSF and gain
  extrapolation, bad-frame state machine, background-noise detector, excitation control; DTX stays out of
  scope), so a lost AMR-NB packet is no longer rendered as silence. A concealed frame costs one decode-side conceal and
  the group encodes, allocation-free; eight mode groups cost eight encodes per packet
  (`benches/forward_transcode_bench.rs`, `docs/cookbook/forwarding.md`).

- **Control contract for push-to-talk forwarding rooms and RTCP APP (`siphon-rtp-proto`).** The engine
  serves all of it (the entries below), and `node_info` advertises a feature for each part.
  - Verbs: `forward_join`, `forward_offer`, `forward_answer`, `forward_leave` and
    `forward_set_source`. Like the other room verbs they take no `scope`.
  - `send_rtcp_app` is addressed by `call_id` + `from_tag`, by a room seat, or to a whole room with
    `except_from_tags`.
  - Events: `rtcp_app`, `forward_source_started` and `forward_seat_inactive`.
  - `profile.floor_fmtp` carries the `a=fmtp:MCPTT` parameters (3GPP TS 24.380 §14) verbatim.
  - Payloads are strict base64 (RFC 4648 §4).
  - A forwarding seat is never reaped for silence, because a push-to-talk listener sends nothing
    while others talk. It is reported as `forward_seat_inactive` instead.

- **RTCP APP packets can be read and built (RFC 3550 §6.7).** This is groundwork for MCPTT floor
  control (3GPP TS 24.380 §8), which sends each floor message as a standalone APP packet, never in
  a compound, with several messages allowed in one datagram (§8.1.1). The compound parser kept only
  the packet type of an APP packet. `rtcp::app_packets` now reads every APP packet in a datagram,
  without allocating, and keeps the 5-bit subtype whole so the MCPTT acknowledgement bit survives.
  `rtcp::write_app` builds one into a caller buffer. Application data that is not a whole number of
  32-bit words is refused rather than padded, because its field coding (§8.1.3) belongs to the
  caller.

- `siphon-rtp-media::translator::Translator`: a per-receiver RTP translator (RFC 3550 §7.1/§7.2) for
  one-to-many forwarding. One stable egress SSRC per receiver; sequence numbers and timestamps stay
  continuous across talker changes, the marker bit is set on the first packet of each run, in-source
  loss is preserved, late packets of the previous source are dropped. Payload is copied unchanged;
  CSRCs and the header extension are dropped, padding is kept. Exposes SR counters.

- **A real-browser check of the WebRTC floor channel.** `scripts/check-floor-channel-chrome.sh` drives
  headless Chrome over the DevTools protocol (no npm packages) against a running engine: the
  `mcptt-floor` data channel opens with Chrome's mDNS host candidates left on, a Floor Request from the
  page reaches the controller as `rtcp_app`, `send_rtcp_app` reaches the page byte for byte, and the
  browser's audio is forwarded. CI runs it as the `floor-channel-chrome` job.

### Changed

- **`rtc-dtls`, `rtc-shared` and `rtc-crypto` move to crates.io 0.21.1; the last-flight fork is retired.** The
  RFC 6347 §4.2.4 last-flight retransmission fix landed upstream (webrtc-rs/rtc#243) and ships in
  0.21.1, so the `[patch.crates-io]` git entries and the `allow-git` exception in `deny.toml` are gone.

## [0.16.0] — 2026-10-30

### Fixed

- **A WebRTC participant in a conference hears the room.** A seat's answer is written from the
  participant's own offer, and nothing removed the offer's stream identity, so it went back to the
  participant: its own `a=ssrc` and `a=msid` (RFC 5576, RFC 8830) and its `a=extmap` header
  extensions (RFC 8285). The browser then bound its receive stream to its own SSRC. The room sends
  under a different SSRC and with no header extensions, so every packet was dropped: everyone heard
  the participant, and the participant heard nothing. The answer now drops all of those lines and
  names the SSRC the room really sends (`a=ssrc:<ssrc> cname:<cname>`). `answer_local` drops them
  too, and names no SSRC of its own.
- **An event raised just after a control reconnect reaches the new connection.** A reconnect gives
  the new connection a receiver on the same event channel as the one it replaces, and until the old
  connection's loop noticed it was superseded it was a second consumer. Woken with its eviction,
  its end of stream and a new event all ready, it picked one at random, and sometimes took the event
  and wrote it into the closed socket: a `call_summary` (or any event) lost to the controller. The
  loop now checks eviction and end of stream first.

## [0.15.5] — 2026-10-29

### Fixed

- **A NATed participant's conference seat is no longer silent both ways.** `conference_join` gated a
  seat's media on the offer's `c=` and aimed the mix there, and never read the `received_from` hint
  a two-party `answer` honours, so a client advertising a private `c=` and sending from its NAT's
  public address had every uplink packet dropped and the mix sent to an address nothing could
  reach. `conference_join` (`profile.received_from`) and `conference_answer` (a new optional
  `received_from` field) now gate on the hinted IP, keeping the SDP's port, and send the mix there
  until the participant's own stream latches, through the same rule the two-party path uses. `symmetric` and ICE seats
  behave as before, and `conference_offer` takes no hint (it has no remote address yet). Advertised
  as `conference_received_from` in `node_info` features.

## [0.15.4] — 2026-10-29

### Added

- **`conference_seat`: seat a live call's leg in a conference room where it stands.** Merging two
  calls into a three-way call no longer means re-INVITEing each far party to move its media a few
  ports along. The leg keeps its endpoint, latched peer, codec, SDES-SRTP contexts or DTLS
  association and ICE pair, so the far party is told nothing. A leg on the in-kernel relay is moved
  onto the decoding path by the same command. The leg's former peer is released only once the seat
  is in, so a refusal (no encoder, a frame the room cannot hold, a full room, a tag already seated,
  a draining node) leaves the call relaying as it was. The call stays registered with the seated leg
  as its one leg: `delete` returns its summary with counters spanning the move, its `dtmf`,
  `call_quality` and `media_started` name the call with `conference_id` beside it, and a silent seat
  raises `media_timeout` for the call without being freed. `conference_leave` hands the leg back to
  its call on the same endpoint. The room marks its first packet toward the seat and sends an RTCP
  `BYE` for the stream it replaces. Advertised as `conference_seat` in `node_info` features.
- **A recorded call can be merged.** A decoded `wav` or `ogg_opus` recording running on a call
  carries over when its leg is seated: same `recording_id`, same file, no gap. It keeps recording
  that party, its voice on its own channel and what the room sends it on the other, survives a
  `conference_leave`, and `recording_finished` fires once, when it is stopped or the call deleted,
  with a duration spanning the move. On a seated call `start_recording`, `stop_recording`,
  `play_media`, `stop_media` and `set_play_gain` act on the seat. A pcap recording, tee, WebSocket
  bridge, interception, subscription, DTMF block or echo mode still refuses the seat, and the reason
  names which.
- **A joined conference seat the idle sweep reaps is now reported**, as a `media_timeout` with an
  empty `call_id`, the room's `conference_id` and the seat's tag, to the client whose join seated it.
  It used to vanish with no event at all.
- `media_timeout`, `dtmf` and `media_started` carry an optional `conference_id`; `call_quality`
  carries both `call_id` and `conference_id` for a seated call leg.
- **A call handed to a voice bot can be recorded.** `start_recording` with `wav` or `ogg_opus` on
  a takeover call (`ws_uri` at answer, or `attach_ws_bridge` on an engine-answered call) used to be
  refused, because nothing on the relay carries that audio. It now taps the bridge session: the
  caller as decoded, before the bot-facing noise suppression, echo cancellation and turn-taking,
  and the bot as rendered toward the caller, so a frame a barge-in flushed is not in the file. Same
  command, fields, event and stop. A bot that displaced one party of a relayed two-party call
  refuses it (`recording-needs-an-anchored-takeover`), since giving that leg back restores a relay
  with no decoded audio to carry the recording on. An idle bridge pays nothing per tick; a stereo
  recording of one costs about 15k instructions per 20 ms tick.
- **One recording across a hand-over to a bot and back.** A decoded recording on an engine-answered
  call used to refuse `attach_ws_bridge` (`ws-takeover-anchor-busy`), so a PBX recording from answer
  could not hand the caller to a bot at all. The recording's sinks now move with the leg: off the
  pipeline before it stops and onto the bot's bridge, across a re-point to another bot, and back on
  a detach. The call is one file and one `recording_finished` whoever has the leg; only the frames
  in flight during each swap are missing. A takeover that does not happen leaves the recording
  running. A pcap recording, which copies wire bytes on the pipeline, still refuses the hand-over.

### Changed

- **`channels: stereo` is honoured on a single-leg call.** With `direction: both`, the caller is on
  the left and what the caller heard on the right: the engine's prompts, or the voice bot that has
  taken the leg. It used to record mono whatever was asked, which would have folded a bot call's two
  parties into one channel, and a recording started before a hand-over cannot change its channel
  count halfway through the file.

- **`record_call` streams one file per party and reports each one.** The answer's `record_call`
  used to keep both directions of the call in memory (~115 MB per direction for an hour at 16 kHz)
  and write `{call}-a.wav` / `-b.wav` from the media actor's teardown with no event, so a recording
  server watching the directory could not tell a file still being written from a party that never
  spoke, and a file the 2 s teardown grace cut short was simply never written. Each party is now an
  ordinary decoded recording: streamed to `{name}.partial` as the call runs, renamed into place when
  the call ends, then reported by its own `recording_finished` with the id `{call}-a` / `{call}-b`.
  A party that never sent audio gets `reason: no_audio` with no `path`, and no file. File names,
  directory, format (mono WAV at each party's decoded rate) and the decode `record_call` forces are
  unchanged. `RecordingEndReason` gains `no_audio`.

### Fixed

- **`answer_local` answers a `sendonly` offer with `recvonly`, and sends that party nothing.** The
  engine-written answer passed the offer's own direction attribute back, so a `sendonly` stream was
  answered `sendonly` (RFC 3264 §6.1 requires the complement), and the single-leg pipeline went on
  sending idle comfort noise to a party that had said it would not receive. That is exactly one
  stream of a SIPREC session (RFC 7866 §6) answered as its own call. The answer now carries the
  complement, and a caller that offered `sendonly` or `inactive` gets no RTP; its audio is still
  decoded, so a WebSocket tee or a recording on the call works as on any other. `node_info`
  advertises `answer_local_direction` so a controller can require it, since the behaviour is the
  engine's and no version of the contract crate implies it.

- **An egress recording of an engine-answered call holds the engine's prompts.** On a single-leg
  call the direction whose egress reaches the caller is the one prompts are played on, and the
  recording tapped the other one, so `direction: egress` (and the prompt side of `both`) recorded
  nothing the caller heard.
- **A decoded recording survives the answer to a re-offer.** The re-answer stood up a fresh media
  actor, which replaced the one holding the recording's sinks, so a `start_recording` (and the
  `record_call` streams) ended at the first re-INVITE with a short file and a `call_ended` nobody
  asked for. Recordings are now carried onto the new path like a tee is, decoding from each leg's
  codec as it now is and resampled into the file's rate: one file across hold, resume and codec
  changes.
- **Stopping one recording no longer ends another on the same call.** The userspace hold is one
  reason per call, and the first recording to stop released it, demoting a promoted relay under
  any other recording on it, which then ended as `call_ended`.

## [0.15.3] — 2026-10-24

### Security

- **rustls-webpki 0.103.16, webpki-roots 1.0.11 and tokio 1.53.3, for RUSTSEC-2026-0382, -0381
  and -0386.** The first two cover certificate verification on the engine's TLS paths (the `wss://`
  bridge and tee, `play_media` over https, TURN over TLS): webpki could accept a chain through a
  distrusted intermediate, and the bundled roots still trusted distrusted emSign intermediates.
  tokio's `AsyncFd` constructors were unsound under I/O safety. Updated in all three lockfiles
  (workspace, `fuzz/`, `crates/siphon-rtp-xdp/`).

### Fixed

- **The echo canceller no longer injects the far end into a line that has no echo.** On a leg
  that returns no echo (a carrier line bridged to a voice bot, say), the delay estimator still
  committed the tallest peak of a noise surface (logged as a weak lock, confidence ~4 to 5), and the
  filter ran against it. The two-path MDF adapts on every block until it has once seen a confident
  echo-only correlation, and on such a line it never does, so it went on learning the caller's
  speech. Afterwards it subtracted a filtered copy of the far end whenever the far end talked alone,
  up to +25 dB on the uplink, and a bot with its own voice detection interrupted itself 1 to 2 s into
  every sentence. The estimator now commits only a peak that clears the confidence threshold, and
  re-aligns only to another such peak. Until one is found the uplink passes through untouched,
  exactly as with cancellation off. A search that found nothing logs `no echo` once at `debug`
  instead of the weak-lock `warn`, and `siphon_rtp_aec_delay_weak_locks_total` now counts those
  cancellers. Separately, the MDF filter never emits a block louder than it arrived. A residual
  above the microphone means the estimate did not predict it, so that block goes out as it came in.
  This also covers the long-tail build, which has no estimator.

## [0.15.2] — 2026-10-19

### Fixed

- **A re-answer that moves the far peer no longer keeps the old latch.** When a 183 came from one
  address and the 200 from another (with a new SSRC), the latch on the first stayed in place, so the
  new peer's packets were dropped as a hijack and media toward it kept going to the old address:
  one-way or no audio from the answer on. Installing a flow (UDP) and registering an SRTP bridge
  endpoint now forget the endpoint's latch when the new gate no longer admits it, or when the rule
  toward it moves to a different signalled destination. The new gate still applies, an unchanged
  reinstall keeps a NATed latch, and ICE endpoints are untouched. XDP already rebuilt the kernel
  latch on install; a test now pins that.

## [0.15.1] — 2026-10-18

### Fixed

- **A WebSocket tee or a decoded recording no longer changes the call it copies.** On a plain
  relay, attaching either promoted the call to the processing pipeline, which decoded and
  re-encoded every packet: the far party got the engine's own stream (new SSRC, sequence and
  timestamps, AMR re-encoded at the engine's mode, SID and DTX lost), and a frame the decoder
  rejected was dropped from the call, so a UE sending payloads the decoder refused went silent
  for the other party the moment transcription started. The relay is now promoted relay-only and
  forwards every packet byte for byte; the tee or recording decodes a copy beside the forward. A
  frame it cannot decode is skipped on the copy, counted in the tee's `frames_dropped` (and so in
  `siphon_rtp_ws_tee_frames_dropped_total`), and logged once at `warn` per direction, then at `debug`.
  A prompt or echo on such a call rebuilds it as a processing actor and now carries every
  attachment across (tee and recording sinks, X3 taps, a pcap capture, a DTMF block), so a tee
  attached alongside a pcap recording or a DTMF block is no longer refused. A call pinned with
  `fax_passthrough` still refuses both.

## [0.15.0] — 2026-10-17

### Added

- **Decoded recordings can be written as Ogg Opus.** `start_recording` takes `format: "ogg_opus"`,
  which records exactly what `wav` does (same taps, `direction`, `channels`, limits, path and
  `recording_finished` event) and Opus-encodes it into an Ogg file (RFC 7845 over RFC 3533) instead
  of writing linear PCM. An hour of a stereo 8 kHz call is ~14.7 MB rather than 115 MB, small enough
  to hand to an HTTP collector. A new optional `bitrate_bps` sets the target (6000 to 510000, RFC
  6716 §2.1.1; default 16000 per channel) and is refused with any other format rather than ignored.
  The encoder is fixed at 20 ms VBR voice frames with in-band FEC and DTX off: FEC protects against
  loss a file never has, and DTX would make the file's timing depend on the encoder's speech
  decision. Pre-skip comes from the encoder's own lookahead (exposed as `OpusEncoder::lookahead`)
  and the last page trims the final frame's padding, so the file decodes to exactly `duration_ms`
  of audio. Pages of about a second are flushed as they complete, so a writer killed mid-recording
  leaves a file that plays up to its last page. A recording rate Opus cannot take is refused, not
  resampled. `node_info` advertises `record_ogg_opus` in `features`. The Ogg page writer is std-only
  and uses the Ogg CRC (polynomial 0x04C11DB7, unreflected), checked against an opusenc-written
  fixture; the output is validated with opusinfo, opusdec and ffprobe. Cost is one Opus encode per
  20 ms in the recording's writer task, 74 µs at 8 kHz mono to ~300 µs at 16 kHz stereo
  (docs/capacity.md).

  **Breaking (Rust API).** `RecordingFormat` is exhaustive on purpose and gained a variant, and
  `Command::StartRecording` gained a field, so code matching the enum or building the command by
  struct literal must handle `OggOpus` and name `bitrate_bps` (`None` reproduces the old behaviour).
  The JSON wire is additive: a frame without `bitrate_bps` is unchanged. An engine from before this
  release cannot parse `"ogg_opus"` and fails the whole control frame (closing the connection; no
  recording is started and the call is unaffected), which is why a controller should check the
  `record_ogg_opus` feature first.

- **`offer_far`: dial a callee after an announcement without changing the caller's answer.** A
  controller that answered the caller in early media with `answer_local` (an announcement before
  the callee is rung) had no way to connect a callee afterwards: `answer` refused a call with no far
  leg, and the caller already held an answer it may not be sent again in another form (RFC 3261
  §13.2.1, RFC 3264 §8). `offer_far` binds a far leg on such a call and returns the offer for the
  callee, leading with the codec the caller was answered with, then the caller's other codecs the
  engine can transcode it to, then the profile's `codec-transcode-X` additions, then
  telephone-event. The prompt keeps playing. The callee's `answer` stops it and relays the two legs
  (a plain relay when they share the caller's codec, the transcoder otherwise) on the caller's own
  port, and returns the caller's original answer byte for byte. A `delete` with a `to_tag` now drops
  just that far leg and puts the caller back on the local pipeline, so a busy callee can be
  followed by another prompt or another dial. Plain RTP callers only for now; an SRTP or ICE caller
  is refused. The NG front-end has no `answer_local`, so this is a native-protocol verb.

- **A room can call a participant out, and two bridged rooms can be unlinked.** `conference_join`
  only answers a participant's offer, so a conference focus that dials a user into a room (RFC 4579
  §5.5, 3GPP TS 24.605 CONF) had no SDP to put in its INVITE. `conference_offer` allocates a new
  seat's endpoint and answers with an SDP offer listing every codec the room can mix in this build,
  widest band first, with telephone-event per clock rate; `conference_answer` takes the
  participant's answer and seats it through the same code a join uses, in the answer's first
  audio format, which must be one the offer listed. Until then the seat is pending: it is freed by
  `conference_leave`, by a refused answer, or by the sweep after `--setup-timeout-secs`. An offered
  seat is plain `RTP/AVP` (a profile asking for SDES, DTLS-SRTP or ICE is refused), and a draining
  node refuses `conference_offer` as it refuses `conference_join`. `conference_unbridge` undoes a
  `conference_bridge` in both directions, whichever way it was made, and a room that is torn down
  is now dropped from the room it was bridged with, which returns to its own rate instead of
  staying pinned at 16 kHz. New counters `siphon_rtp_conference_offers_total` and
  `siphon_rtp_conference_answers_total`.

### Fixed

- **A WebSocket tee and a SIPREC fork keep streaming after a re-offer.** The answer that completes
  a re-offer (a hold, a resume, a codec change) re-installs the call's media path. On a plain relay
  that wrote the in-kernel `Forward` rule over the `Redirect` the tee's promotion had taken, so the
  promoted actor stayed registered with the tee's sinks and the SRS raw tee on it and was never fed
  again: the tee kept its socket open, `frames_sent` stopped and no `ws_tee_ended` came. On a path
  that now transcodes, the answer's fresh actor replaced the old one and everything attached to it.
  The answer now retires a stranded actor, holds the relay in userspace again as its holds require,
  re-attaches every answered subscription's raw tee, and re-taps the tee from the codecs the legs
  carry now, converted into the rate and channel layout it announced in `start`. A tee that cannot
  follow the new path is ended with `call_ended` so the controller can re-attach it. Not yet carried
  across a re-offer: a pcap or decoded recording, a DTMF block and an X3 interception.

- **`conference_join` seats a participant in a codec the room can bridge, and refuses a seat it
  cannot hold.** A join took the offer's first audio codec and nothing else, and never read the
  profile's codec flags, so a VoLTE terminal whose offer lists EVS first was refused although it
  offered AMR-WB right behind it, and a profile could not withhold a codec from a seat. The seat is
  now chosen the way `answer_local` chooses a single leg's codec, from the same code: the offer's
  codecs in offer order, edited by the codec flags, and the first one the engine can decode, encode
  and hold in the room is taken. The answer names only that codec, with the payload type and
  `a=fmtp` it was offered under (an AMR seat keeps its payload format and `mode-set`), and the
  telephone-event at its clock rate. When nothing qualifies the join is refused with every offered
  codec and why it was not taken, so a build without `amr` says so for each AMR payload type.
  A join also answered `ok` before the room had seated anyone, and the room then dropped the seat
  without a word for a duplicate from-tag, a 65th seat, a packetization interval over 120 ms or a
  decoder and encoder that disagree. The join now waits (at most 1 s) for the room's verdict and
  answers a refusal as an error naming it, leaving no member, route or empty room behind. The
  conferencing cookbook said Opus is refused in a room, which has not been true since Opus gained
  an encoder, and its room `play_finished` example left out `from_tag`, which is always sent.

### Security

- **rustls 0.23.46, for RUSTSEC-2026-0346, -0347, -0348 and -0349.** rustls carries the engine's
  TLS on the shipped path: the `wss://` bridge and tee, `play_media` over https, TURN over TLS and
  DTLS. Updated in all three lockfiles (workspace, `fuzz/`, `crates/siphon-rtp-xdp/`).
  `siphon-rtp-proto` does not depend on rustls.

## [0.14.0] — 2026-10-13

### Fixed

- **`node_info` lists G.729 on a build that has it.** A node built with the `g729` feature
  answered and transcoded G.729 calls and left `G729` out of its `codecs` list, so a dispatcher
  that routes on the list kept those calls away from the only nodes able to serve them. The list
  was a hand-kept one beside the codec factory. It is now derived from the factory: every codec it
  has an arm for is asked of it, so a codec is listed exactly when the build decodes and encodes
  it, and a test holds the registry to the factory's own arms. The order of the list changed
  (`telephone-event` is last); the names did not.
- **A WebSocket server that accepts a connection and never answers no longer stops the control
  connection.** `attach_ws_tee`, `attach_ws_bridge` and a `ws_uri` / `ws_tee` profile make the
  engine dial an address the controller names, and that dial had no bound. Against a process
  that completed the TCP handshake and then did nothing (stuck, overloaded, a backlog nobody
  accepts on) it never returned, and because a connection's requests were served strictly one
  after another, nothing after it was served either: no health probe, no other call's `offer`,
  not the `delete` of the call itself. One hung endpoint took the node's whole media control
  down for as long as it stayed hung. Two changes. The dial is bounded, from name resolution
  through TCP and TLS to the end of the upgrade, by `--ws-connect-timeout-ms` (3 s by default,
  `ws_connect_timeout_ms` in the config file), and running out fails that command with
  `dial <uri>: timed out after N ms ...` and closes the half-made connection. And a command that
  dials runs beside the connection's loop: requests for the same call wait behind it, in order,
  and everything else is served at once. Its response can therefore arrive after those of
  requests sent later, which is what the request `id` is for. A failed dial leaves the call's
  media untouched, as before.
- **An interception delivery endpoint that accepts and never answers is given up on and
  retried.** The X3 connect had no bound either. It runs in its own task, so it stalled no
  command, but a stuck Mediation Function held the delivery on one connection attempt with
  nothing logged and nothing retried. Each attempt now gets 10 s, then the usual backoff.

### Added

- **`siphon_rtp_ws_dial_timeouts_total`**, `..._connect_failures_total`, `..._tls_failures_total`
  and `..._handshake_failures_total`: failed WebSocket dials by class, each also logged at
  `warn` with the call, the URI and the class.
- **One engine can anchor several functions on the same SIP Call-ID.** A control frame may carry
  a top-level `scope`, and the engine keys the call by `(scope, call_id)`. A P-CSCF, a BGCF and
  an MRF on one call path can then share an engine, each with its own ports, offer/answer state,
  timers and events, where the second of them used to be answered `unknown call`. The scope is a
  name the controller chooses (1 to 64 bytes of ASCII letters, digits, `-` and `_`), it applies
  to every verb that names a `call_id`, and a frame without one addresses the unscoped call
  exactly as before: the request, response, event and snapshot bytes of an unscoped call are
  unchanged. Events for a scoped call carry the same `scope` key. A scoped call is reachable by
  every client that names its scope, so two instances of one function sharing a scope meet in
  one call (offer from one, answer or delete from the other); `list` still returns only the
  calling client's own calls, one scope per request. A scope is not an access boundary. See
  [Call scope](docs/control/json.md#call-scope) and
  [Sharing one engine between functions](docs/deployment.md#sharing-one-engine-between-functions).
- `siphon-rtp-proto`: `Scoped<T>` carries the scope around `Request` and `Event`, with
  `validate_scope`, `normalize_scope`, `MAX_SCOPE_LEN`, `Command::call_id_mut` and
  `Event::call_id_mut`. No existing type changed, so this is additive for a crate that builds
  against it.
- `node_info` lists `scope` in `features`. An engine without it reads a scoped frame as an
  unscoped one, so a controller checks the feature before relying on scopes.
- `siphon_rtp_scoped_offers_total` counts the calls anchored under a scope.

### Changed

- A snapshot of a scoped call carries its scope and is written at format version 3, which a
  standby from before scopes refuses instead of restoring the call unscoped. Unscoped snapshots
  stay at version 2 and restore in both directions across the upgrade.
- A `call_id` containing the control character U+001F is refused. No SIP Call-ID can hold one.

## [0.13.0] — 2026-10-12

### Fixed

- **AMR and AMR-WB are sent in the payload format that was negotiated.** The engine wrote
  octet-aligned payloads on every AMR leg, whatever the offer said, and read a received payload
  by trying one format and then the other. RFC 4867 §8.1 makes bandwidth-efficient the format of
  a stream whose `a=fmtp` has no `octet-align=1`, which is what a VoLTE handset offers first, so
  such a leg was sent a stream it could not read. Both formats are now implemented in both
  directions, a stream uses the one its offer/answer settled, and a payload that does not match
  its own table of contents is dropped and counted (§4.5.1) instead of being tried in the other
  format.
- **The answer returns the AMR parameters it was offered.** RFC 4867 §8.3.1 has `octet-align`,
  `crc`, `robust-sorting` and the `mode-set` come back unmodified. An AMR-WB answer always said
  `octet-align=1` and narrowed the `mode-set` to the one mode sent, and an AMR answer carried no
  `a=fmtp` at all. Both now return what was offered, add `mode-change-capability=2`, return an
  offered `max-red`, drop unknown parameters, and advertise `a=maxptime:240`.
- **A payload type in a configuration the engine does not implement is no longer selected.**
  Frame CRCs, robust sorting, interleaving, a second channel, or a `mode-set` naming a mode the
  codec lacks: the answer falls to the next payload type, and an offer with nothing else is
  refused with `no-encodable-codec`. A VoLTE handset's offer of each codec in both formats is
  answered AMR-WB bandwidth-efficient (3GPP TS 26.114 Table A.3.1).
- **AMR honours the `mode-set`.** AMR was sent at 12.2 kbit/s whatever the `mode-set` allowed.
  Both codecs now send the highest mode of the set (3GPP TS 26.114 §7.5.2.1.2.1), which for an
  AMR-WB leg with no `mode-set` is 23.85 kbit/s where it was 12.65: set `--amr-wb-max-mode 2` to
  keep 12.65.
- **Codec mode requests follow RFC 4867 §4.3.1.** A request for a mode outside the `mode-set` was
  moved to the nearest allowed mode; it is now ignored. A CMR of 15 after a request lifts it,
  where the request used to stick for the rest of the call. AMR requests are acted on, where only
  AMR-WB ones were. `mode-change-period=2` and `mode-change-neighbor=1` from the peer are obeyed.
- **A received SID or NO_DATA frame is silence, not an error**, and a frame with the Q bit clear
  is concealed rather than decoded. Every frame of a multi-frame packet is decoded, where only the
  first was. A lost AMR packet is silence instead of an error from the concealment call.
- **A transcoded call is answered with a codec the engine can transcode.** On a call the engine
  transcodes, the offerer was held on the codec it listed first, whatever that was. An offer led
  by a codec the engine relays but does not decode (EVS ahead of AMR-WB and AMR, as a VoLTE
  terminal sends it) had its `answer` refused with `cannot decode the ingress codec`, after the
  far side had already answered. The offerer is now answered the first codec of its offer the
  engine can transcode to the far side's, in its own order of preference. The `answer` is refused
  only when there is none, and the error names the offered codec and the answered one.
- **A codec directive removes the first offered codec like any other.** `codec-mask`,
  `codec-strip`, `codec-consume`, their `all` forms and a `codec-offer` whitelist left the first
  audio codec of the offer in what the far side was sent, ahead of the `codec-transcode` targets:
  the rule that keeps an `m=` line from going empty looked at the removals and not at what was
  added. A far side that knew that codec was offered it although the profile masked it, and no
  profile could offer G.711 alone. The first codec now stays only when nothing is added in its
  place. With no codec of the offer left, the added ones lead the format list, ahead of
  telephone-event.
- **A transcoded answer maps telephone-event at the clock rate it was offered.** It was always
  written as `telephone-event/8000`, on the first event payload type the offer declared, so an
  offer of `telephone-event/16000` and `telephone-event/8000` had its 16 kHz payload type come
  back relabelled (RFC 3264 §6.1). The answer now keeps the payload type whose clock rate is that
  of the selected codec (RFC 4733 §2.1), at the rate the offer gave it; an offer with none at that
  rate keeps the one it has. The far side's answer and a locally answered call are read the same
  way. The HA call snapshot carries the rate, and a snapshot from an older node restores it as
  8 kHz.

- **`codec-strip` of the first offered codec no longer forces a transcode.** Strip shared the
  reading of `codec-mask`: the offerer was held on the codec that had been removed and the call
  transcoded, whatever the far side answered. With `codec-strip-EVS` alone the far side answered
  AMR-WB, which the offerer had offered too, and the `answer` was refused for want of an EVS
  decoder on a call that needed no codec at all. Strip now only removes: the offerer follows the
  far side's answer and the call is a relay. `codec-mask` and `codec-consume` still hold the
  offerer on its first codec when the engine can transcode it.

### Added

- **`codec-transcode-AMR`**, and both AMR targets are offered in both payload formats,
  bandwidth-efficient first (GSMA IR.92 §3.2.5). An added codec whose dynamic payload type the
  offer already uses moves to a free one instead of being left out.
- **`--amr-max-mode`, `--amr-wb-max-mode`, `--amr-mode-request`, `--amr-wb-mode-request`** (and the
  same keys in the config file): the highest mode the node sends, and the codec mode request it
  puts in what it sends (default 15, none).
- **AMR packs one frame per 20 ms of the negotiated `ptime`**, up to four in a packet.

### Changed

- The RTP path of both AMR codecs no longer allocates per packet.
- The HA call snapshot carries the AMR `a=fmtp` parameters, so a restored call keeps its payload
  format. A snapshot from an older node restores as bandwidth-efficient.

### Not implemented, stated

- AMR discontinuous transmission: no SID frames are sent, and a received silence period is
  played as digital silence, not comfort noise. Redundant frames from a peer are decoded as new
  audio. See [AMR on RTP](docs/codecs.md#amr-on-rtp).

### Not included, and why

- **Telephone-events are not rescaled between event clocks.** An event is forwarded to the other
  leg with the timestamp and duration it arrived with. Between a 16 kHz leg and an 8 kHz one that
  leaves the duration the far side reads off by the ratio of the two clocks, and the `duration_ms`
  of a `dtmf` control event is computed at 8 kHz whatever the leg's clock. Rescaling the duration
  alone would not be right either: the event's timestamp has to be placed on the egress stream's
  own timeline, which needs per-event state the media path does not keep. See
  [Mode-set, ptime, DTMF](docs/cookbook/transcoding.md#mode-set-ptime-dtmf).

## [0.12.2] — 2026-10-06

### Fixed

- **An answer the engine writes itself declines the streams it does not carry.** `answer_local`
  and `conference_join` copied every section they do not handle back as the offer wrote it, which
  is right for a relay (the far party answers it) and wrong for an answerer. An offer with an
  active `m=video` beside its audio was answered with the offerer's own video port and its own
  direction, so `recvonly` came back as `recvonly` where RFC 3264 §6.1 allows `sendonly` or
  `inactive`, and a client can drop the whole session over it, audio included. The same happened
  to `m=application`, to a second `m=audio`, to `m=image`, and to a text stream the engine did
  not anchor. Each is now answered with port 0 (RFC 3264 §6), keeping its place, transport and
  formats. A stream the offer already declined is untouched, and a relayed offer or answer still
  carries these sections through unchanged.
- **An audio codec edit no longer reaches into another media section.** The `codec-strip` /
  `codec-mask` / `codec-offer` policies, and the single-codec answer a transcoded or locally
  answered call is given, drop `a=rtpmap` and `a=fmtp` lines by payload type, and they dropped
  them from every section of the SDP. Payload types are scoped to their own media description
  (RFC 4566 §5.14), so a relayed `m=video` whose dynamic numbers overlapped the audio ones lost
  its codec lines, and its `a=ptime` on a transcoded call. A video section ahead of the audio
  one could also lend its codec name to an audio payload type, so the policy removed the wrong
  codec or none. Both now read and edit the audio section only.

## [0.12.1] — 2026-10-05

### Fixed

- **An SRTP answer to a leg that was offered plain RTP is refused.** A callee offered `RTP/AVP`
  that answered `RTP/SAVP` with its own `a=crypto` was accepted as a plain relay: the engine
  forwarded its ciphertext to a caller that had negotiated plain RTP, sent it plaintext it
  expected encrypted, and answered the caller's `RTP/AVP` offer with `RTP/SAVP` carrying the
  callee's key. The answer is now refused with `secure-answer-to-plain-offer` (RFC 3264 §6.1) and
  the call is left as it was. A leg that should be on SRTP has to be offered it, with
  `transport_protocol`.
- **A keepalive no longer hides why a secure leg is being dropped.** Each flow warned once about
  a datagram it could not decrypt, whatever the reason. A phone's NAT keepalive on the media port
  is too short to be SRTP, so it took that one warning as `packet too short`, and the
  authentication failure on every packet after it was logged at `debug`. Each reason now has its
  own first warning (failed authentication, unknown MKI, not SRTP at all), and it carries the
  datagram's size, SSRC and sequence number.

## [0.12.0] — 2026-10-05

### Added

- **A decoded recording can be started on a crypto bridge.** `start_recording` with `format: "wav"`
  refused an SDES or DTLS-SRTP call on a shared codec, because the bridge relays without decoding
  and so has no post-decode audio to tap. The ordinary secure phone-to-phone call could therefore
  not be recorded once it was bridged. The recording now decodes the plaintext the bridge holds
  between its two transforms, where a WebSocket tee and lawful interception already tap: after the
  source gate, the latch and the SRTP authentication, so a forged or replayed packet is never
  written. The bridge keeps relaying, nothing is re-keyed, and no media actor is built. A bridge
  originates no audio, so `egress` is the callee's stream and `both` is each party once. Packets
  are decoded as they arrive, with no jitter buffer or concealment ahead of the file. The `pcap`
  form is still refused on a secure call: it captures wire bytes, which there are ciphertext.
- **A health check the runtime image can run.** The image is distroless, so a container health
  check had no shell, `curl` or `wget` to ask `/healthz` with. `--healthcheck <ADDR>` makes the
  engine binary the probe: it asks `GET /healthz` on a running engine's `--metrics-addr`, exits
  `0` on a `200` and `1` otherwise with the reason on stderr, and starts nothing. Liveness, not
  readiness, so a draining node is not restarted under its calls. Both daemons take the flag.

### Changed

- **The HEP collector can be named, and a bad value is refused.** `SIPHON_RTP_HEP_COLLECTOR` took
  an `ip:port` only, so a deployment that addresses its collector by service name could not use
  it, and a value that did not parse turned export off behind one `warn` line while the node kept
  running. It now takes `host:port` with a DNS name or an IP literal. A malformed value, or a
  `SIPHON_RTP_HEP_AGENT_ID` that is not a number (which used to be read as `0`), fails the start.
  A well-formed collector that cannot be resolved or connected yet does not hold media back: the
  engine starts, reports it once at `error`, and retries until export begins. Unset or empty
  still means off.

### Fixed

- **A decoded recording of a two-party call mixes the parties.** On a call carried by the media
  path, a `wav` recording put both parties into one buffer, which laid their audio end to end
  instead of summing it: ten frames from each side came out as twenty frames alternating between
  them, and thirty with `direction: "both"`. `egress` in stereo wrote an empty file. Each source
  now has its own channel, so `mono` is a true sum and `stereo` is caller left, other side right.
  `both` is what the caller said and what the caller heard, and `egress` alone is mono.
- **A silent party no longer costs the other its audio.** A two-party recording or stereo
  WebSocket tee waited for a frame from each side, and while one side sent nothing (a hold, a
  phone that suppresses silence) the other side's audio older than 160 ms was overwritten. The
  quiet side is now filled with silence once the wait reaches 160 ms, and what is still waiting
  when a recording stops is written out instead of discarded.
- **A lawful interception on a crypto bridge survives a re-INVITE.** Re-registering a bridged
  call's flows (any renegotiation of an SDES bridge, or a new DTLS association) rebuilt them
  without the X3 tap. The call kept relaying, the interception still reported itself attached,
  and no content was delivered from that point on. The tap now moves to the rebuilt flow, as the
  tee's and the recording's do.
- **Re-attaching a tee streams to the new server.** `attach_ws_tee` on a call that already had a
  tee replaces it, but the replacement's sinks carried the same label as the old tee's, so
  tearing the old one down removed both. On a call carried by the media path it also released
  the hold that keeps the call decoded. The second attach answered `ok`, announced
  `ws_tee_started` and streamed nothing. Each attach now labels its own taps, and a replacement
  keeps the hold.
- **A tee and a recording no longer displace each other on a bridged leg.** A bridge endpoint held
  one plaintext tap, replaced on every attach and cleared on every detach. It now holds a set keyed
  by consumer, so the two coexist and each is removed by its own tag.
- **A renegotiation no longer silences a tee on an SDES bridge.** Re-registering a call's bridge
  flows (any re-INVITE) built them with no tap, so a tee attached before a hold heard nothing
  after it while still reporting itself attached. The taps now move to the rebuilt flows.
- **A leg in a family the relay has no address for is refused, not bound to loopback.** A relay
  given one routable address (`--relay-bind-ip 203.0.113.10`) answered a `c=IN IP6` leg by binding
  `::1` and advertising it, a fallback meant for the NIC-free test posture where every peer is on
  the same host. The SDP was valid and the call connected, and the peer sent its media to its own
  loopback: nothing arrived in either direction and every counter read zero. The offer is now
  refused with `no IPv6 media address configured` (or `IPv4`, the other way round), and the reason
  names the two ways out: give the relay an address in that family with a second `[[interface]]`
  entry under the same name, or bridge the leg with the `address family` flag. A wildcard bind
  address is refused the same way. A relay whose configured address is itself loopback keeps the
  old behaviour, so tests and CI are unchanged. Named interfaces bind by exact address and were
  never affected. New `DatapathError::NoAddressForFamily`, and `AddressFamily` implements `Display`.

## [0.11.0] — 2026-09-30

### Added

- **A runtime `attach_ws_bridge` takes a media profile.** The command carried only `call_id` and
  `ws_uri`, so a bot attached at runtime always ran at the leg's own codec rate with VAD, barge-in,
  echo cancellation and noise suppression off: a G.711 leg's `start` frame said 8000 where the same
  bot answered with `ws_sample_rate: 16000` said 16000. It now takes an optional `profile`, read and
  validated exactly as the answer path reads the profile carrying `ws_uri` (one shared resolver).
  Only the wire rate and uplink processing are read; the leg's gate, codec and keying are untouched.
  Absent, nothing changes: a takeover runs with processing off at the leg's rate, a re-point keeps
  what it had. The field is omitted from the wire when unset and defaulted when missing, so older
  controllers and engines interoperate.

## [0.10.0] — 2026-09-29

### Added

- **The engine answers WebRTC callers itself.** `answer_local` without `ws_uri` refused a DTLS-SRTP
  caller (`secure-offerer-unsupported`) and echoed an ICE caller's own credentials back with no agent
  behind them, so a browser could not reach an IVR, announcement or voicemail box directly. The
  handshake now keys the local pipeline, and with `--ice-full` the agent runs on the leg: the
  pipeline sends nothing until a pair is selected and then sends only to that pair, never to the
  signalled `c=`. Without an agent the answer declines ICE instead.
- **An SDES-SRTP caller toward a plain callee can be transcoded.** The only pipeline for that shape
  was the offerer bridge, which never decodes, so a codec mismatch was refused on the answer
  (`secure-offerer-unsupported`), and so were recording, noise suppression, echo cancellation, beep
  detection and a tee. An SRTP phone calling out to a plain trunk on another codec could not be
  connected at all. The new `SrtpOffererMedia` pipeline holds the caller's `SecureLeg` in the media
  actor. A DTLS-SRTP caller in the same position is transcoded as well (`DtlsOffererMedia`): the
  handshake keys the caller's directions of the media actor, and nothing crosses before it does.
- **A bot can join a call the engine answered.** `attach_ws_bridge` refused every `answer_local`
  call (`ws-takeover-not-answered`), which is every call a controller answers, so a bot could only be
  named at answer time. It now takes the leg from the engine's own pipeline, and a detach gives it
  back. The pipeline is stopped and awaited first, and an SDES-SRTP leg's context moves to the bot's
  leg intact. Refused (`ws-takeover-anchor-busy`) while a recording, tee, SIPREC subscription, DTMF
  block, echo or interception runs on the pipeline.
- **A negotiated WebSocket takeover can be detached.** `detach_ws_bridge` refused a bridge
  negotiated with `ws_uri`, so once a bot held a leg it held it until the call ended, and nothing
  could be played, recorded or routed afterwards. On a single-leg call the caller is now handed to
  the engine's own pipeline, the same anchor `answer_local` builds without a bot. An SDES-SRTP leg's
  key material moves with it, so the SRTP context carries on. A DTLS-SRTP leg keeps its association
  and an ICE leg its agent and selected pair, both ways. A two-leg negotiated takeover is still
  refused.
- **`media_started` event.** Raised once per leg when its first packet clears the source gate,
  naming the leg, the address the packet came from (when latched) and the signalled one, so a
  controller can wait on media rather than on a fixed delay, and see a NAT when the two differ.
  Detected from the datapath's own activity stamp, so it covers every path, including flows the XDP
  program relays in-kernel. `call_summary` legs carry `media_started_at_unix_ms`, absent for a leg
  that never carried media. `siphon-rtp-proto` gains `Event::MediaStarted`, `LegSide` and the
  `LegSummary` field; the field is additive on the wire but breaks a struct literal, hence the minor
  bump of the proto crate.

### Fixed

- **An ICE takeover sent its downlink to the signalled address before the agent selected a pair.**
  The bridge's downlink was seeded with the `c=` and only re-pointed by the selection, so the bot
  audio rendered before it went to a candidate the agent may never choose (RFC 8445 §12).
  It now has no destination until the selection. Detaching such a leg also missed that it ran ICE
  (the check read state `answer_local` never sets), so the pipeline it landed on sent to the `c=` too.
- **Conference seats and WebSocket takeover legs export their RTCP.** They terminate RTCP rather
  than relay it, so they never reached the export. Each now publishes the RTCP it receives (a secure
  takeover leg's SRTCP decrypted), and a seat's captures are filed under the `sip_call_id` it named on
  `conference_join`, which is now validated like the offer's.
- **X3 loss is reported when delivery reconnects.** Content dropped while the Mediation Function was
  unreachable was reported only on the first loss-report tick of the connection that ended the
  outage, up to five seconds after it came back. It is now reported as the connection comes up.
- **A `record_call` recording is never visible half-written.** The teardown flush created the file
  and then filled it, so a collector watching the directory could pick up an empty or truncated WAV.
  It is now written under a temporary name and renamed into place.
- **`answer_local` no longer overwrites a live call with the same call-id.** It used to register its
  single-leg call on top of whatever was there, so an `answer_local` sent for an in-dialog re-offer
  on what was really a two-party relay cut the far party's audio, orphaned the relay's ports,
  endpoint index entries and datapath flows, and counted the client's quota slot twice. Now a call
  with a far leg (a relay, or an offer awaiting its answer) is refused with
  `answer_local: call-has-a-far-leg` and left untouched, and another client's call-id gets
  `unknown call`. Re-answering the client's own single-leg call still works and replaces it through
  the `delete` path, only after the replacement has validated and bound its ports, and is admitted
  at a full quota.
- **Two secure parties on different codecs are each shown their own.** The secure↔secure transcode
  was missing from every "is this call transcoded" check, so the answer to the caller was not narrowed
  to the caller's codec and could name the callee's instead: a caller that only offered PCMU was told
  to send PCMA. The checks now read one list. The same gap left a secure pair's transcode out of the
  `fax_passthrough` guard.
- **A tee named on the answer decodes a secure call instead of bridging it.** `ws_tee` was not one of
  the reasons `resolve_pipeline` decodes a call, so an SDES-SRTP callee, two SDES parties, or a
  DTLS-SRTP callee on a shared codec resolved to a crypto bridge, and the tee was then refused against
  the bridge that choice produced. A tee now counts like a recording: those calls take `SrtpMedia`,
  `SrtpTranscryptMedia` and `DtlsMedia`. A plain relay is unchanged; the tee still promotes it for its
  own lifetime and demotes it on detach. A secure caller toward a plain callee takes its transcode
  twin (`SrtpOffererMedia` or `DtlsOffererMedia`). `fax_passthrough` now refuses `ws_tee` in the profile, like every
  other flag that decodes.
- **A tee can be attached mid-call to a crypto bridge.** `attach_ws_tee` refused an SDES or DTLS-SRTP
  bridge because the bridge relays without decoding. The tee now takes the plaintext the bridge
  already holds between its two transforms, where the lawful-interception tap sits, and decodes it
  in a task of its own. The bridge keeps relaying, nothing is re-keyed, and detaching the tee takes
  the tap off again.
- **Every userspace media path counts what it drops.** Only the SDES bridge reported refused
  datagrams to `packets_dropped`. The media pipeline (which carries every locally answered leg), the
  DTLS bridge, the conference, the text and fax relays and the WebSocket takeover logged a refusal at
  `debug` and counted nothing, so a leg refusing every packet ended with `packets_dropped: 0`. All of
  them now report through one path, and the first refusal of each kind per flow is logged at `warn`
  with the source it came from and the gate it failed. A failed SRTP authentication on the media and
  text pipelines is now counted as a drop too; it still keeps the call alive, as before.
- **A `play_media` blob travels as base64.** It was serialized as a JSON array of decimal byte
  values, roughly 3.5 characters per byte, so against the 1 MiB control frame a prompt over about
  300 KB could never play. It now goes out as `data_base64` and fits up to `MAX_PLAY_BLOB_LEN`
  (783,360 bytes). The engine still reads the old `data` array. The key changed with the encoding so
  that an older engine refuses a new controller's blob instead of playing base64 text as audio. An
  oversized frame's error now names the blob bound and the alternatives. The proto crate drops its
  `serde_bytes` dependency.
- **Exported RTCP is filed under each leg's SIP Call-ID.** HEP captures were correlated by the
  engine `call_id`, which a controller mints for the media session and which matches neither leg's
  dialog, so no collector could put a call's RTCP next to its signalling. The new
  `ProfileFlags::sip_call_id` (on the offer for the offerer's leg, on the answer for the answerer's)
  is now the correlation id of every capture for that leg, and survives an HA failover. Unset, the
  engine `call_id` is used as before.
- **RTCP is exported from every leg the engine carries in userspace.** Only the plain relay was
  tapped, so SDES and DTLS-SRTP bridges, secure and plain transcodes and locally answered legs
  exported no RTCP at all. Each now publishes the RTCP it receives, decrypted, through the new
  `Datapath::rtcp_tap`.
- **A locally answered leg honours `symmetric` and `subnet-source`.** The pipeline behind
  `answer_local` (and behind an offer nobody answered) gated the caller on the exact signalled IP
  whatever the profile asked for. A NATed phone that signals its LAN address had every packet
  refused, so an IVR heard nothing and a voicemail recorded silence, and the only thing a controller
  could do about it was `received_from`. The gate posture is now recorded when the call is set up and
  applied when the pipeline is built, as on every two-leg path. An Opus caller's voicemail is now
  covered by a test too; nothing Opus-specific was wrong.

## [0.9.1] — 2026-09-27

### Fixed

- **A secure offerer whose `a=crypto` carries an MKI is heard again.** RFC 4568 §6.1 lets a key-param
  name a master key identifier (`inline:<key>|<lifetime>|<value>:<length>`), and RFC 3711 §3.1 / §3.4
  then put that MKI in every SRTP and SRTCP packet under the key, between the encrypted portion and
  the authentication tag. The `a=crypto` parser dropped it, so the receiving context authenticated
  over the wrong bytes and refused every packet from such a peer. On a bridged call the result was
  one-way audio: the peer's media arrived, none of it was forwarded, and the reverse direction, under
  the engine's own MKI-less key, worked. It showed up when the SRTP party was the *offerer*, because
  that is the side whose own key the engine decrypts with. The MKI is now carried on the key material,
  written on protect and checked on unprotect (a packet naming another MKI is refused before
  authentication), and replicated in the HA checkpoint. A checkpoint written by an older version
  restores without one. Only the first key-param is keyed, as before.
- **Datagrams the SRTP bridge refuses are counted in `packets_dropped`.** A failed decrypt, a source
  the gate does not admit, and a latch rejection were each dropped at `debug` with no counter, so a
  whole direction could disappear with the CDR showing packets in, none out and none dropped. New
  `Datapath::note_dropped` adds them to the endpoint's count on both backends, and the first
  authentication failure per flow is logged at `warn`.
- **`call created` logs the offerer's own security.** `secure` only ever described the far leg, so a
  secure offerer toward a plain callee logged `secure=false`. The line now also carries
  `offerer_secure`.

## [0.9.0] — 2026-09-25

### Added

- **T.38 fax is relayed over UDPTL.** With the SDP layer able to anchor an `m=image` section, the
  engine now allocates a UDPTL endpoint per leg and relays the fax stream between them, gated and
  latched as its own inbound surface — RTPBleed is per-stream, so a fax stream gets its own copy of
  the source gate and latch rather than riding the audio's.
  **It deliberately does not ride the datapath's `Forward` fast path.** A UDPTL datagram is not RTP:
  its first two octets are a sequence number, so its leading byte walks the whole 0–255 range as the
  fax progresses and aliases every RFC 7983 demux class. As a `Forward` flow a fax would be dropped
  in the datapath for roughly three datagrams in four, and the quarter landing in the media range
  would be worse than dropped — the SSRC reader returns garbage rather than nothing for a datagram
  that merely looks like RTP, pinning the latch to a value that changes every packet. The stream is
  therefore `Redirect`ed and relayed in userspace, which is the arm the design already sanctions for
  non-RTP, and leaves the `Forward` path's RTP-only rule untouched.
  The latch is address-only and learns exactly once, because a UDPTL stream carries nothing that
  could prove a new source is the same stream. The existing symmetric latch could not be reused: it
  deliberately does not store an SSRC-less learn, so on a stream that never has an SSRC it accepts
  every source forever — which under the opt-in `symmetric` posture is no gate at all. One
  consequence is deliberate: a mid-call NAT rebind stops a fax rather than following it. A fax that
  stops is retried; a fax that follows an attacker is not a fax.
  The stream is never parsed — the bytes that arrive are the bytes that leave — so this adds no
  parser for untrusted input. Relaying a datagram costs ~24 ns and dropping one ~4 ns, so refusing a
  flood is cheaper than carrying the fax.

- **The SDP layer parses and re-originates a T.38 fax section (`m=image` / UDPTL).** Until now an
  `m=image` section was `MediaKind::Other` and passed through byte for byte, so the fax media
  advertised the UE's own address and went around the engine — correct on a flat network, broken
  behind NAT, and in neither case what an SBC was asked to do. Worse, a T.30 switchover usually
  *replaces* the audio stream rather than sitting beside it, and that re-INVITE has no `m=audio` line
  at all: `parse` and `rewrite` both failed it outright, so every fax call that tried to switch to
  T.38 failed the re-INVITE. The section is now parsed (`MediaInfo::image`), anchored or declined
  through a directive of its own (`ImageRewrite`), and the audio-less case has its own entry points
  (`parse_session`, `rewrite_image_only`) rather than making the audio transport optional in the ~25
  places that read it. A transport the engine cannot relay — T.38 over TCP or over DTLS — is
  **declined** with port 0 (RFC 3264 §6) rather than passed through, because passing it through is a
  silent topology change. The T.38 attributes themselves are copied untouched: they are a contract
  between the two fax endpoints, not with the relay. This is the SDP half only; the UDPTL datapath
  follows.

- **`fax_passthrough`: a call can be pinned to opaque relay.** A fax is a modem signal, not speech, and
  every stage of the media pipeline that helps a voice call destroys it — noise suppression and echo
  cancellation subtract from the waveform, loss concealment invents samples the far modem's demodulator
  reads as data, and a codec cycle requantizes it. Nothing stopped that happening: a transcode is never
  asked for, it is *derived* from the two legs' primary codecs, so a G.711µ caller and a G.711A callee
  silently took the userspace media path and the fax failed with every counter reading healthy. The new
  profile flag makes the intent explicit and the engine refuses to violate it: an offer/answer that also
  asks for noise suppression, echo cancellation, beep detection, recording or a WebSocket bridge is
  rejected, as is a codec-manipulation directive or an answer whose codec does not match the offer's,
  and mid-call the verbs that would promote the relay into the decoding pipeline are refused for the
  call's life. The verbs that promote for verbatim relay only — pcap recording, DTMF block, X3
  interception — are deliberately unaffected, which is why the gate is on the promotion *mode* rather
  than on the call. It is an assertion rather than a feature: a same-codec relay already forwards
  opaquely, so on a correctly configured fax call the flag changes nothing except what the engine will
  agree to do next. Carried in the HA checkpoint, because losing a safety assertion across a failover
  would let a later verb undo it.

## [0.8.1] — 2026-09-25

### Fixed

- **An SDES answer named the wrong offer line, so a multi-suite SRTP caller was one-way.** The
  engine answered every secure offerer with its own key under tag 1, whatever line it had actually
  accepted. A phone offering an AEAD suite first and `AES_CM_128_HMAC_SHA1_80` second read the
  answer as accepting its first line (RFC 4568 §5.1.2 makes the tag the identifier), encrypted under
  that context, and the engine could decrypt none of it: the caller was heard by no one while the
  call looked healthy in both SDPs and the drop counters. The answer now echoes the accepted line's
  tag and suite at every answerer: offer/answer (audio and text), `answer_local`, and conference
  seats. Relatedly, a `_32` line listed ahead of an `_80` one was accepted and keyed although the
  SRTP context only runs the 80-bit tag; such lines are now skipped like any other unsupported suite.

- **Four fuzz targets existed and were never run.** The CI fuzz job iterated a hand-written list of
  nine targets while `fuzz/Cargo.toml` declared thirteen, so `ice_agent_fuzz`, `ice_candidate_fuzz`,
  `red_parse` and `li_pdu_fuzz` — all of them parsers of untrusted bytes, which the house rule says
  must decode-or-error rather than panic — were fuzzed by nobody, and the job reported green the
  whole time. The list is now read from `fuzz/Cargo.toml` at job start, so declaring a `[[bin]]` is
  the only step needed to get it fuzzed and the list cannot drift again; enumerating nothing fails
  the job rather than passing vacuously. (All four were run locally before being added: no crashes.)

### Changed

- **The fuzz job runs its targets in parallel and pins `cargo-fuzz`.** It was a serial loop that
  also rebuilt `cargo-fuzz` from source on every run, unpinned — the only `cargo install` in CI
  without a `--version`/`--locked`, directly below two jobs that pin `cargo-deny` exactly. It now
  installs `cargo-fuzz 0.13.2 --locked` and fans the targets out over a matrix sharing one cache
  key, so wall-clock time is roughly one build plus the 30 s smoke rather than the sum of all of
  them, and the toolchain is no longer resolved fresh on each run.

## [0.8.0] — 2026-09-22

### Added

- **A call that is still ringing is no longer reaped as a dead media path.** Media is anchored when a
  controller *builds the offer*, before it dials, so a call nobody has answered yet has no media by
  definition — its silence is not a path that failed, it is a path that has not been asked for. The
  reaper knew only "held" and "not held", so it judged that silence against `--media-timeout-secs`,
  and with both at 30 seconds the anchor beat the controller's own ring budget by the fraction of a
  second between anchoring and arming the ring deadline. A call that merely rang out therefore ended
  as a media fault, and the ring-timeout path that records the far end's failure response and fires
  the route-failure hook never ran. A call anchored by `offer` that has carried **no** accepted packet
  on any leg is now measured against its own `--setup-timeout-secs` (default 300, `0` disables it) and
  reported with a new `media_timeout` reason, `setup_timeout`, so a controller can tell "the far end
  went silent" from "nothing ever arrived" and route the second to the same place as its own ring
  timeout. The first accepted packet on any leg moves the call onto the dead-path rule for the rest of
  its life, so a mid-call failure is still reaped at `--media-timeout-secs` unchanged, and a held call
  is still judged by `--held-media-timeout-secs`. `answer_local` gets no setup phase — that command
  *is* the answer, so media is due one round trip later — nor does a call restored from an HA
  checkpoint, whose media path the standby adopts already live. Conference seats keep the two
  ceilings they had: a controller only seats a leg it has already answered. This is the split
  rtpengine makes between its `timeout` and its `silent-timeout`.

- **A control client can present a stable identity that survives a reconnect.** `authenticate` now
  carries an optional `controller_id`, and the engine resolves it to the same internal client
  identity on every connection, so a reconnect re-attaches to the calls that identity owns, to its
  event stream and to its quota. Identity used to be the accept-loop ordinal, which died with the
  socket — and because a controller reconnects with backoff for the life of its process, this was
  never a restart-only concern. A TCP blip stranded every call that was live at that moment, with
  nothing in either log saying so: `delete` answered `unknown call`, so a BYE could never tear the
  call down; a re-INVITE could not be renegotiated; the call-id was refused for a fresh offer and
  stayed poisoned for the life of the dialog; the media CDR was pushed to a client that had gone;
  and the ports, descriptors and pipelines stayed held until the idle reaper found them — which for
  an orphan whose media was still flowing was never. A connection that presents no id is unchanged
  in every respect, and a frame from a client built before the field is accepted as it always was.
  No ownership scope was widened to do it: `list` and `delete` stay owner-scoped, so enumerating a
  shared engine is still safe by construction. The id is an identity claim rather than a credential
  — where a secret is configured it is honoured only on a connection that presented the matching
  token — and one identity carries one live connection, a second claim closing the first.

  **Breaking (Rust API).** `Command::Authenticate` is an existing struct variant and gained a field,
  which `#[non_exhaustive]` at the enum level does not make additive (see VERSIONING.md), so code
  constructing it by struct literal must now name `controller_id` — `None` reproduces the old
  behaviour exactly. The JSON wire is **not** affected: the field is `#[serde(default,
  skip_serializing_if)]`, so an older client's frame is accepted unchanged and a newer client's
  frame is byte-identical to the old one when it presents no id. This is why the release is 0.8.0
  rather than a patch: a caret-compatible 0.7.3 would have reached embedders through
  `cargo update`.
- **Two SDES-SRTP parties are now bridged as a transcrypt.** Two SRTP-only desk phones calling each
  other is the ordinary internal call, and the engine refused it: bridging them means holding a key
  pair per party and re-encrypting every datagram from one party's key to the other's, and only
  one-sided bridges were wired. The refusal also arrived on the `answer`, so both phones rang, the
  callee picked up, and the call collapsed a fraction of a second later — which pushed controllers
  toward passing such calls through unanchored, and that only works while both phones can reach each
  other directly. The engine is now the cryptographic far side of both parties (four SRTP/SRTCP
  contexts, neither party's key ever shown to the other). It stays a *crypto* bridge: the payload is
  never decoded, so any codec crosses, including ones the engine has no decoder for, and the cost is
  one decrypt plus one encrypt — 507 ns per packet against 261/266 ns for a one-sided leg, i.e.
  exactly the sum. What it cannot do is yield the decoded audio, so recording, prompts, noise
  suppression, echo cancellation, beep detection and a codec mismatch on a secure pair are still
  refused, now saying that rather than blaming the transcrypt that carries the same pair without
  them. `checkpoint` is refused for such a call, because the HA record carries one secure leg and
  this call has two; the call itself keeps running. Bridging SDES to **DTLS** remains unsupported —
  two keying mechanisms rather than two keys — and is refused on the `offer`, before either party is
  rung.

  Internally, a bridge flow now names *which party's* leg sits on each side of its transform instead
  of deriving it from a one-sided crypto op, because on a transcrypt the direction no longer implies
  the key. A flow naming a leg its call plan does not carry installs nothing for the whole call and
  logs an error, rather than running that side unkeyed. Lawful interception taps the plaintext
  between the two transforms, which on a transcrypt is the only plaintext the call has anywhere.

- **A secure pair that needs the decoded audio is now transcoded rather than refused.** The
  transcrypt above never decodes the payload, so a recording, a prompt, noise suppression, echo
  cancellation, beep detection or a callee answering a different codec still had nothing to attach
  to — and a recorded internal call between two desk phones is an ordinary thing to ask a PBX for.
  Such a call now resolves to a media pipeline holding **both** parties' SRTP legs instead of the
  bridge: each direction decrypts under the party it faces and encrypts under the party it forwards
  to, and the plaintext between them is what the recorder, the prompt mixer and the DSP see. Neither
  party's key reaches the other, exactly as on the bridge. The controller asks for nothing new — the
  same offer and answer resolve to whichever form the call needs. Both parties' SRTP rollovers are
  carried across a renegotiation; seeding only one would restart the other party's ROC on every
  re-INVITE and its peer could not verify it (RFC 3711 §3.3.1). Lawful interception taps this shape
  in the pipeline, where its plaintext actually is, not on a bridge the call does not have.
  `checkpoint` is refused for it for the same reason as the bridge form: two secure legs, one record.

### Fixed

- **`checkpoint` now refuses a call it cannot replicate, instead of handing back a blob that fails
  at failover.** The HA snapshot record describes one topology — a two-party call whose *far* side
  may be secure — and `restore` has always rejected anything else. It rejected it at the worst
  possible moment, though: during the failover, having accepted a `checkpoint` that looked like it
  worked. A **secure caller** was the sharp edge, because it was recorded as a plain `Srtp` bridge,
  so the eventual rejection named a kind the call never was (`restore of a Srtp call is not yet
  supported`) and a standby that did accept it would have resumed the call with the caller demoted
  to plaintext. `checkpoint` now declines a secure-offerer, secure↔secure or DTLS-SRTP call up
  front and says which part of its state the record cannot hold, while an operator can still act on
  it. `restore` keeps its own checks as defence in depth. A WebSocket-bridged call was already
  declined for having no far leg at all, and keeps that more specific reason.

- **A `record_call` recording is now actually written.** Two independent defects, either of which
  was enough to lose the file, and both silent: the call answered `ok` and carried audio throughout.

  The media actor writes the WAV in the code that runs *after* its mailbox loop ends, and that code
  was unreachable. Tearing a call down sent the actor a `Stop` and then aborted its task on the very
  next line; the actor was parked on its mailbox, so the abort dropped that future and the teardown
  never ran. This lost the recording on **every** pipeline, plaintext included. A stopped actor now
  gets a bounded grace period to finish before it is aborted. (`start_recording`, the pcap verb, is
  a different mechanism and was never affected — the engine stops those from its own registry.)

  Separately, a call only reaches a media actor at all when something needs the decoded audio, and
  the secure-far-leg arm of that decision tested a shorter list than every other arm: a codec
  mismatch and beep detection, but not `record_call`, `noise_suppression` or `echo_cancellation`. An
  `RTP/AVP` ↔ `RTP/SAVP` call on a shared codec therefore resolved to the crypto bridge, which has
  no media actor, no recorder and no use for `record_path`; noise suppression and echo cancellation
  were inert on those calls for the same reason. All four arms now read one definition, so a new
  flag is added in one place.

- **A bridged leg now replies where its peer's media actually comes from.** `symmetric` (and the
  default signalled gate) admitted a NATed phone's packets from its NAT binding, and the SRTP bridge
  then kept answering the private address in the phone's `c=` line for the rest of the call — so
  every externally bridged call to a phone behind NAT was one-way, and the engine's own record
  reported it healthy, because a send to an unreachable address still counts as a send. The reply
  destination is documented to follow the peer's accepted packets and every other egress path did
  so; the bridge was the exception. It now keeps its own symmetric-RTP latch, through the same
  `SymmetricLatch` the pipeline and the WebSocket takeover use so they cannot drift on what counts
  as a NAT rebind and what counts as a hijack. The latch runs on the *plaintext*, after the source
  gate and after SRTP authentication, so on a secure leg a source that cannot produce a packet
  authenticating under that party's key can never steer the reply — a stronger gate than the plain
  relay path can apply. A leg whose transport an ICE agent owns does not latch at all.

- **The call record reports the address a leg actually replied to.** `Event::CallSummary` read only
  the datapath's latch, which is never written for a `Redirect` leg, so every bridged, transcoded,
  secure or recorded call reported the party's *signalled* address however far its media had moved.
  The bridge and the media pipeline now publish what their latches adopted and the record reads all
  three in turn. This is what made the one-way-audio fault above invisible from the engine's output:
  finding it took a host capture.

### Changed

- **A secure-offerer posture the engine can never key is now refused on the `offer`, not the
  `answer`.** `resolve_pipeline` runs at the answer, so an SRTP caller aimed at a callee the engine
  could not bridge to got an SDP back, the callee rang, the callee picked up, and only then did the
  call collapse with `secure-offerer-unsupported` and a 500 to a caller who was already saying
  hello. Nothing about the decision needed the answer: the far leg's keying is settled from the
  **offer's** own `transport_protocol` and stored on the call, so the predicate the answer tested
  was already true one verb earlier. What remains in this class after the transcrypt above is an
  SDES caller toward a **DTLS** far leg; the `offer` now returns that refusal and creates no call,
  which also removes the incentive to paper over the symptom by relaying the pair unanchored. The
  answer keeps the cases only an answer can know — the two legs' codecs differing, a `record_call` /
  `noise_suppression` / `echo_cancellation` / `beep_detection` flag first named on the answer
  profile, and a renegotiation that changes the posture. The `secure-offerer-unsupported` token is
  unchanged, so a controller matching on it needs no edit; only the verb that carries it moves.

- **DTLS-SRTP now runs on a sans-I/O stack, and a lost last flight no longer strands a call.** RFC 6347
  §4.2.4 makes the sender of the last handshake flight responsible for retransmitting it: that side
  cannot know its flight arrived, so when the peer repeats its own final flight, the last flight has to
  be sent again. The engine never did. When it was the DTLS **server** and its flight 6
  (ChangeCipherSpec + Finished) was lost, the peer retransmitted until it gave up while the engine
  considered the handshake complete and exported its keying material — a call that is up, carries no
  media, and logs nothing. Neither the previous DTLS implementation nor its successor can do this
  unaided (both complete their state machine and stop re-entering it), and replaying the cached records
  verbatim does not work either, because the peer's replay window (§4.1.2.6) drops them: a conforming
  retransmission needs fresh record sequence numbers from the state machine. The DTLS crate was
  therefore rebuilt on a sans-I/O handshake the engine drives itself — one task per leg instead of two
  detached ones — so the association outlives its handshake and answers repeats for 60 s after keying,
  rate limited to one flight per 200 ms per leg. The fix itself is carried as a patched dependency and
  has been filed upstream. Along the way the association is now addressed by a fixed internal key, so
  an ICE re-point moves where records are sent without ever starting a second handshake, and a second
  completion can no longer re-key a live leg (which would have restarted its SRTP rollover counters
  mid-call, RFC 3711 §3.3.1).

### Fixed

- **Dropping a conference seat now retires its DTLS bridge registration.** A DTLS seat registers a
  bridge flow when it joins, carrying its association, its destination watch and the tasks driving its
  handshake. Call teardown reached those, but a seat can be dropped while the room lives on —
  `conference_leave`, a failed connectivity checklist, the idle reap — and those paths freed the
  datapath endpoint and stopped the ICE follower while leaving the bridge registration behind. A
  seat's handshake and drain tasks therefore outlived the participant, and a long-running room
  accumulated one set per seat that had come and gone. Each of those paths now retires the endpoint
  from the bridge beside the follower it already stopped.

## [0.7.2] — 2026-09-16

### Fixed

- **The engine's ICE now advertises `ice2`.** RFC 8839 §4.2.1.5 requires an RFC 8445 agent to put the
  `ice2` value in `a=ice-options`, in every offer (§4.3.1) and answer (§4.3.2), and a peer that does not
  see it may treat the agent as an RFC 5245 one. The re-originated ICE block, which both the offer
  toward the callee and the answer toward the caller carry, advertised only `trickle`. It now carries
  `a=ice-options:trickle ice2`.
- **A DTLS-SRTP caller's RTCP now reaches a callee that declines `a=rtcp-mux`.** The caller
  multiplexes, so its plain callee was offered `a=rtcp-mux` on a single port. A callee may answer
  without it (RFC 5761 §5.1.1) and keep RTCP on a port of its own, and its RTCP was then aimed at a
  port the engine had never bound for the call, while the caller's SRTCP had no RTCP port to leave by
  on the plain side. The offer now binds a separate RTCP port beside `a=rtcp-mux` (advertised with
  `a=rtcp` when it is not RTP port + 1). The answer keeps it when the callee declines multiplexing, so
  the bridge carries RTCP both ways, and frees it when the callee multiplexes.
- **`echo` on a call not yet in the media pipeline no longer sends the caller comfort noise first.**
  A single-leg (offer-only) call is promoted with comfort-noise idle egress, and the new actor's
  playout tick fires as soon as the actor runs. Echo was switched on by a control message only after
  the promotion returned, so that first tick could send the caller a frame of comfort noise ahead of
  its own reflected audio. The promotion now builds the actor with echo already on, the same way a
  secure caller's actor is built already gated.
- **A DTLS-SRTP leg behind NAT is keyed on the address ICE validated, not on its `c=`.** A WebRTC peer's
  checks, handshake and media come from the transport ICE chose, which for a browser behind NAT is not
  the address its SDP signals (RFC 8445 §7.3.1.3). Two things broke that on the DTLS bridge, on a
  terminated DTLS-SRTP caller and on a DTLS callee alike. The bridge gated the secure endpoint on the
  signalled address, so under `--ice-full` the peer's handshake was dropped even after ICE selected its
  real transport. And on the default ICE-lite responder the engine started the handshake toward `c=` at
  once and never moved it, where RFC 8445 §12.1.1 has a lite agent send nothing before a valid pair and
  then send to it. On an ICE-gated leg the bridge now leaves source gating to the datapath's
  check-validated gate, which already admits only the authenticated source, and holds the handshake
  until ICE has validated the peer's transport: the full agent's selection, or the source of the first
  check the ICE-lite responder accepts. Records and SRTP follow that source. The datapath publishes it
  through a new `Datapath::watch_ice_validated`, on both the UDP and XDP backends.
- **A DTLS-SRTP conference seat, and a DTLS leg that gains ICE on a re-offer, follow the validated source
  too.** An ICE-lite conference seat started its handshake at `c=` exactly as the two-party bridge had.
  And a re-offer that first added ICE to a live DTLS leg kept its association (the certificate had not
  changed, RFC 8842 §5.5) without ever re-pointing it, so the other party's audio kept going to the
  address the caller had left. The seat now holds its handshake for, and sends its records to, the
  source ICE validated, and a kept association follows the validated source of whatever ICE session its
  renegotiation settled on. A secure WebSocket takeover runs ICE only under a full agent, whose
  selection it already waited for.
- **An ICE-lite conference seat is sent the mix at the transport its connectivity check validated.**
  Only a full-agent seat was re-pointed when ICE chose (`ConferenceControl::IceSelected`); an ice-lite
  seat has no agent to choose at all, so the room kept aiming its mix at the `c=` the participant
  signalled and moved only when that participant's own first packet latched the reply. A NATed seat
  that listens before it talks therefore heard nothing, and its mix went to an address that never
  asked for it, against RFC 8445 §12.1.1. An ICE seat now follows `Datapath::watch_ice_validated` for
  as long as it is seated, and hands the room the same selection a full agent would.

## [0.7.1] — 2026-09-15

A WebRTC (DTLS-SRTP) caller can now reach a plain RTP callee through `offer`/`answer`, and stays keyed
across a renegotiation from either side. Two keying fixes ride along: a caller whose SRTP the engine
terminates no longer has its own `a=crypto`, or its DTLS `a=fingerprint`/`a=setup`/`a=tls-id`, handed
to the callee when either party renegotiates.

**A patch.** `siphon-rtp-proto` changes only a doc comment (`ProfileFlags::dtls`); every type and the
JSON wire are unchanged, so a controller on `^0.7` needs nothing. The internal path-deps move from
`"0.7.0"` to `"0.7.1"`.

**Still to come.** A DTLS-SRTP caller that does not multiplex RTCP is refused rather than bridged, and
without `--ice-full` its handshake runs toward the signalled address rather than waiting for a
validated ICE check.

### Added

- **A DTLS-SRTP (WebRTC) caller can be bridged to a plain callee on the two-party relay.** An
  `offer` of `UDP/TLS/RTP/SAVP[F]` that asks for a plaintext far leg (`dtls: off`, or a
  `transport_protocol` that is not a secure profile) now terminates the caller's DTLS. The callee is
  offered plain RTP without the caller's `a=fingerprint`, `a=setup` or `a=tls-id`. The caller is
  answered as a DTLS peer: the engine's own `a=fingerprint`, an `a=setup` from the RFC 4145 §4.1
  answer table (`active` against `actpass`, as RFC 5763 §5 recommends, unless a `dtls: passive` answer
  directive asks for `passive`), and a new `a=tls-id` only when the offer carried one (RFC 8842
  §5.3). The handshake keys the caller's leg in that role, against the fingerprint it offered, and the
  userspace DTLS bridge relays plaintext to the callee (`PipelineKind::DtlsOfferer`), including the
  callee's separate RTCP port when it does not multiplex. Before, the caller's keying was relayed to
  a callee that refuses it, or, with `dtls: off`, the caller was answered in plain RTP it has to
  reject, so the call connected with no media. 0.6.0 listed this shape as not done. With no transport
  or DTLS directive the offer's keying still passes through untouched, for a callee that is itself a
  DTLS peer.

  Refused rather than half-carried, each with `secure-offerer-unsupported`: a secure far leg (a
  transcrypt between two keys), a caller that does not multiplex RTCP (a DTLS-SRTP session protects
  one port pair, RFC 5764 §3, and the bridge runs one), and a call that needs the decoded audio (a
  codec change, recording, noise suppression, echo cancellation or beep detection). A caller with no
  `a=fingerprint` (RFC 5763 §5) is refused with `secure-offerer-unkeyable`, and its ports are freed.

  A renegotiation from either party keeps the caller's association while its fingerprint and
  `a=tls-id` stay the same: the engine keeps its role and repeats its `a=tls-id` (RFC 8842 §5.3,
  §5.5), and to the caller's answer to a re-offer from the callee it takes the complement of the
  caller's `a=setup`. A changed fingerprint or `a=tls-id` is a new association (RFC 8842 §3.1),
  answered with a new `a=tls-id` and handshaken against the new certificate. A re-offer or answer from
  the caller that drops DTLS, its fingerprint or RTCP multiplexing is refused.

### Security

- **A secure caller's own SRTP key no longer reaches the callee in a renegotiation.** When the engine
  terminates an SDES-SRTP caller toward a plain callee, both the caller's re-offer and the caller's
  answer to a re-offer from the callee are rewritten for the callee, and both rewrites passed the
  caller's `a=crypto` and `RTP/SAVP` straight through: the callee was handed the key the caller
  encrypts its media with, and told the leg was secure while the engine kept sending it plain RTP.
  Both now present the callee's leg as the plain RTP the original offer presented, the rule the offer
  already applied. A terminated DTLS-SRTP caller's `a=fingerprint`, `a=setup` and `a=tls-id` are
  stripped the same way.

### Fixed

- **A runtime shutting down while DTLS-SRTP handshakes are pending no longer hangs.** Dropping the DTLS
  bridge only detached its handshake tasks. A pending handshake's transport channels went with the
  bridge, so the DTLS connection's reader retried a read that failed at once, in a tight loop, and a
  passive handshake has no timeout to end it. With such a handshake on every runtime worker, shutdown
  waited on workers that never parked, and each of them spun a core until it did. The bridge now aborts
  every session it still owns when it is dropped, as per-call teardown already did.
- **A call that ends under a decoded recording now finishes the recording before the call is reported
  gone.** `delete` and the media-timeout sweep released the media actor and left the WAV writer to
  finish on its own, so `delete` could answer before the file was finalized, `recording_finished`
  arrived at some later moment, and the recording was never removed from the engine's registry (one
  entry leaked per call ended under a recording). Both now detach the recording and wait for its
  header to be finalized, so `recording_finished` naming `call_ended` is already queued when they
  return, which is the ordering the control reference already promised.
- **A bridge facing a secure caller refuses the verbs that need decoded audio, as a bridge facing the
  callee does.** On an SDES-SRTP caller terminated toward a plain callee, `subscribe_request` answered
  `ok` with a SIPREC offer for a fork that would never carry a packet, and `start_recording` (pcap or
  WAV), `attach_ws_tee` and `block_dtmf` failed with an unrelated error ("media actor unavailable", or
  the tee's WebSocket dial). A crypto bridge relays SRTP without decoding it whichever party it faces,
  so all five are now refused as a secure call up front, on that bridge and on the new DTLS-SRTP
  caller's bridge.
- **A DTLS-SRTP offer without `a=setup` is answered `passive` by `answer_local` and by a conference
  seat.** RFC 4145 §4.1 makes an offer that omits the attribute `active` and its answerer `passive`.
  Both paths answered such an offer `active`, so both ends took the DTLS client role and the handshake
  could not complete. They now follow the same RFC 4145 §4.1 answer table as the two-party relay.
- **RTCP now crosses a DTLS-SRTP bridge whose plain side keeps RTCP on its own port.** The bridge
  only ever relayed the two RTP endpoints. When the plain party did not multiplex RTCP (RFC 5761
  §5.1.1), the DTLS peer's SRTCP was decrypted onto the plain party's RTP port, and the plain
  party's RTCP port had no flow, so its reports never reached the DTLS peer. SRTCP from the DTLS
  peer is now decrypted onto the plain party's RTCP port, and RTCP from that port is carried as
  SRTCP on the DTLS leg. That port accepts only RTCP, gated to the plain party's signalled source
  like the RTP side, and it follows a re-offer that moves the plain party between multiplexed and
  separate RTCP. The DTLS leg itself still multiplexes, as WebRTC requires.
- **An answer or re-offer now tells each party the RTCP multiplexing the engine bound for it.** The
  SDP presented to one party is rewritten from the other party's, and without an `rtcp_mux` directive
  that party's `a=rtcp-mux` line was copied across. A caller that offered separate RTCP was answered
  with `a=rtcp-mux` whenever the callee multiplexed, which RFC 5761 §5.1.1 does not allow (an answer
  carries it only if the offer did), so the caller moved its RTCP onto the RTP port while the engine
  kept sending to the RTCP port it had bound. The line now follows the leg's own ports whenever the
  two parties differ, and is left byte for byte as before when they agree.

## [0.7.0] — 2026-09-14

G.729, RFC 6035 voice-quality reports, and one SSRC latch for the whole relay. The latch work closes a
gap the security design had named but left open: a userspace media leg set to `symmetric` accepted
injected media from any address, because its latch only declined to move the reply instead of
dropping the packet. Every datapath and pipeline now runs the same state machine and drops what it
rejects.

**A minor, not a patch.** `Event::CallSummary` gains `started_at_unix_ms` and `ended_at_unix_ms`, and
`LegSummary` gains `local_address`, `remote_address`, `egress_ssrc` and `payload_type`. A new field on
an existing struct variant or a plain struct breaks construction from another crate, so a controller
on `^0.6` must move to `^0.7`. The JSON wire stays backward compatible: every added key is optional and
one an older consumer ignores. The internal path-deps move from `"0.6.0"` to `"0.7.0"` with it.

**One behaviour change to be aware of.** A transcode, conference, text or WebSocket-takeover leg now
drops a packet from a new source that cannot prove it is the latched stream, as the relay path always
did, where it used to decode, mix or forward it. That includes a sender on the signalled address that
changes both port and SSRC at once.

**Known issue.** On the separate `siphon-rtp-xdp-daemon`, the kernel verifier rejects the XDP program
on at least a 7.0 kernel (`R1 offset is outside of the packet` at the forward path's first payload
read), so the daemon falls back to the UDP datapath. The default `siphon-rtp` binary is unaffected.

### Added

- **RFC 6035 voice-quality reports.** A controller can now send a SIP `vq-rtcpxr` report (a PUBLISH,
  or a NOTIFY to a subscribed collector) for each leg of a finished call. `siphon_rtp_proto::vq_rtcpxr`
  models the RFC's whole `VQSessionReport` grammar and writes the body, and `SessionReport::for_leg`
  builds one from a `call_summary` leg plus the SIP identities only the controller knows. For that the
  `call_summary` event now carries the call's wall-clock start and end, and each leg its local and
  remote media address, the SSRC the engine sent and the payload type.

  The body is checked against the RFC's own example (§4.7.3) rather than against itself, with two
  corrections the ABNF forces on that example: its `LocalAddr` SSRC lacks the `0x` prefix, and its
  STOP is dated before its START. A report is written from the engine's side of the leg, and the
  engine's G.107 MOS goes out as `MOSCQ` only when it includes the delay term. Two kinds of leg have no
  report, and `for_leg` says so instead of inventing a field: a leg relayed without a userspace media
  actor has no measured SSRC, and a call restored from an HA checkpoint does not know when it started.
  Sending the report is the controller's job; the engine speaks no SIP.

- **G.729, bit-exact in both directions against the official ITU-T test sequences**, behind the
  off-by-default `g729` Cargo feature — the same posture `amr` has, and for the same reason: the
  feature gates *transcoding*, and relaying G.729 has always worked without executing a codec.

  Ported from the ITU-T G.729 Release 3 fixed-point reference, function by function, and validated
  the way `docs/codecs.md` requires: every `*.bit` must reproduce its `*.pst` and every `*.in` its
  `*.bit`. That is 726 720 samples across `algthm`, `erasure`, `fixed`, `lsp`, `overflow`, `parity`,
  `pitch`, `speech` and `tame` in the decode direction, and 8100 frames across the six sequences that
  ship an input in the encode direction, with zero mismatches — a claim a round trip could not make,
  since a shared encode/decode bug passes one and fails both of these.

  Three details worth knowing. The ITU basic operators the codec is written against were already in
  the tree under `amr/`, so they moved to a shared `itu` module rather than being restated; their
  interpolation tables are shared too, but the routines indexing them deliberately are not, because
  the two lineages differ in Q format and in the direction of a denormalising shift. G.729's decoder
  *reacts* to arithmetic saturation, rescaling its whole excitation history and re-synthesising, so
  the ITU `Overflow` flag had to be exact: it is observed by comparing each saturating operator's
  result against the same arithmetic done wide, rather than reimplemented, and the `overflow`
  sequence is what proves that equivalent. And the gain and LSP predictors are now one type each,
  held by both directions — the reference keeps a file-scope copy per direction, and sharing the type
  is what keeps them in step without coupling them.

  **Annex B — voice-activity detection, discontinuous transmission and comfort noise — is included**,
  and is bit-exact too: all six `annexb` sequences decode to their `.out` and all four that ship a
  `.bin` encode to their `.bit`. An inactive frame becomes a two-octet silence descriptor or nothing
  at all, and the decoder makes the background the descriptor last described, stepping the level
  rather than jumping so both ends stay together frame for frame. Exactly one thing in that port is
  not obvious from the base codec and only the vectors would have caught it: the adaptive postfilter
  must skip its harmonic filter on an inactive frame, or the search finds a pitch in the random
  comfort-noise excitation and the background buzzes.

  RFC 3555 §4.1.13 makes `annexb=yes` the default when the attribute is absent, and the engine
  follows that rather than the convenient reading: a peer that sends no `a=fmtp:18 annexb=` is taken
  to want Annex B, and only an explicit `annexb=no` turns discontinuous transmission off for what the
  engine sends. Descriptors are decoded whatever the leg negotiated. A frame the encoder chooses not
  to send produces no RTP packet; the engine states its own posture explicitly in every G.729 answer
  it presents rather than leaving it implied, since the parameter's default means silence is itself a
  declaration. The egress timestamp still advances, because the audio happened,
  while the sequence number does not, because a skipped frame is not a lost one and counting it as
  loss would corrupt the peer's RFC 3550 §6.4.1 reception report.

  Annex A needs nothing of its own — it is a reduced-complexity encoder whose bitstream the base
  decoder reads (ITU-T G.729 Annex A §A.1).

  Two signalling gaps went with it, both of which would have read downstream as "unknown or
  unsupported codec" on a call the engine could carry. **Payload type 18 was missing from the RFC
  3551 §6 static table**, so an offer of `m=audio 5004 RTP/AVP 18 8` with no `a=rtpmap` — legal, and
  common from gateways — resolved to the peer's *second* codec, and an offer of 18 alone resolved to
  nothing. And the annex spellings gateways put in the rtpmap (`G729A`, `G729B`, `G729AB`) were
  refused outright; they now fold onto the one registered encoding name, since they are the same
  bitstream family and Annex B is chosen by `annexb=` rather than by the name.

  Every egress path that can carry a codec in discontinuous transmission now sends no packet for a
  frame the encoder declined, rather than an empty datagram: the transcode pipeline, the conference
  room and `MediaLeg::encode_rtp`. All three keep the egress clock across the gap and none advances
  the sequence number.

  **Encoding is 21 % faster than it landed** — 97.5 µs to 76.8 µs per 20 ms packet, and 48.1 µs to
  27.3 µs on the inactive path a call on hold spends its time in. The open-loop pitch correlation and
  the autocorrelation's lag terms are wrapping-`i32` SIMD dot products rather than saturating
  accumulations, which is exact rather than approximate: both callers first scale their input until a
  total energy fits in 32 bits, and Cauchy-Schwarz then bounds every correlation inside that window
  by it, so the saturating operator's guard can never fire. The equivalence is a `debug_assert`
  against the loop it replaces, so every conformance run re-proves it. What is *not* vectorised is
  deliberate and recorded: the synthesis filter's saturation is load-bearing — the `overflow`
  sequence exists because the decoder reacts to it — and the two inverse filters accumulate products
  with no provable bound.

### Changed

- **One SSRC latch state machine instead of three.** The UDP datapath, the userspace pipelines
  (transcode, conference, text, WebSocket takeover) and the in-kernel XDP fast path each carried their
  own copy of the RFC 3550 §8 latch that tells a NAT rebind from an RTPBleed hijack, and the copies had
  already drifted apart. All of them now run `source_latch_verdict`. The kernel reaches it through a
  thin adapter, because its latch map has no room for a latch without an SSRC: RTCP that arrives
  before any RTP is forwarded there without latching. An exhaustive test pins that adapter to the
  kernel's previous decisions, case for case, since the verifier-loaded program cannot run under
  `cargo test`.

  One userspace behaviour moves. A pipeline used to re-pin its latch to a new SSRC whenever the
  latched source changed stream; it now keeps the first SSRC, as both datapaths always did, so a new
  source has to carry that SSRC to move the latch.

  The RTPBleed checks (the off-path race, hijack versus rebind, the demux) are now written against
  the `Datapath` trait in `siphon_rtp_datapath::conformance`, behind a `conformance` feature, so the
  next backend runs them instead of inheriting no cover.

### Security

- **A userspace pipeline now drops a packet its latch rejects.** On the datapath relay, a new source
  that cannot prove it is the latched stream (a different SSRC, or no SSRC at all) is dropped. The
  userspace pipelines (transcode, conference audio and text, the text relay, WebSocket takeover) only
  declined to move the reply address and still decoded, mixed or forwarded the packet, so with
  `symmetric` set, where the source gate is open and the latch is the only constraint left, such a leg
  accepted injected media from any address. They now decide the latch after SRTP authentication and
  before the packet is used, and drop a rejected one without counting it as media activity. The same
  drop applies under the default signalled-source gate, where only a sender on the signalled address
  can reach the latch in the first place.

- **rustls 0.23.45, for RUSTSEC-2026-0285.** 0.23.44 accepted a TLS 1.3 handshake message sent at the
  wrong encryption level when it followed a key-changing message in the same record, where RFC 8446
  §5.1 requires the connection to be closed with `unexpected_message`. The handshake transcript is
  still authenticated, so a peer on the path could not alter or complete a handshake with it. rustls
  carries the engine's TLS: the `wss://` bridge and tee, `play_media` over https, X3 delivery and TURN
  over TLS. Updated in all three lockfiles (workspace, `fuzz/`, `crates/siphon-rtp-xdp/`), and the XDP
  lockfile also moves off the yanked `spin` 0.9.8 to 0.9.9. `siphon-rtp-proto` does not depend on
  rustls.

## [0.6.0] — 2026-09-13

Eight gaps a PBX runs into that a trunk-facing SBC and a voice-AI bridge never did. A call on hold
was torn down after 30 seconds, because hold and a dead media path are identical at the packet layer
and the engine parsed the SDP direction attribute nowhere. A prompt could not play as a bed, so hold,
queue and park music all stopped after one pass. `play_dtmf` answered `ok` on a leg it had nothing to
send the digits on. The two recorders that existed are audit artefacts rather than voicemail
messages. A prompt was decoded from scratch on every call that played it, and A-law, µ-law and
extensible WAV were refused outright. The shared secret could only come from the environment. A
conference room could not be played into or recorded. And an SDES-SRTP caller could not reach an
announcement, an IVR or a voicemail box at all — while on the two-party relay that same caller's own
key was handed to the callee.

**A minor, not a patch.** Four changes to `siphon-rtp-proto` add a field to an existing struct
variant or change a field's type, which `#[non_exhaustive]` does not make additive: `repeat_times` on
`Command::PlayMedia` becomes `Option<PlayRepeat>`, `Event::MediaTimeout` gains `reason`,
`CmdResult::Ok` gains `recording_id`, and `Command::StartRecording` / `Command::StopRecording` grow
recording fields. A controller floating on `^0.5` does **not** pick this up and must move to `^0.6`.
The **JSON wire stays backward compatible throughout** — every message a controller sends today keeps
its meaning, and every added key is one an older consumer ignores. The internal path-deps move from
`"0.5.0"` to `"0.6.0"` with it, which a patch cut did not need.

**Two behaviour changes to be aware of.** A call either party has taken off `sendrecv` is measured
against a new `--held-media-timeout-secs` (default 7200) instead of `--media-timeout-secs` (default
30); a `sendrecv` call that goes silent still reaps at 30 s. And an `RTP/SAVP` offer on the two-party
relay is now terminated by the engine rather than passed along, so the callee is offered plaintext
`RTP/AVP` where it previously received the caller's own `a=crypto`.

### Fixed

- **A failed bind is no longer reported as an exhausted port pool.** `bind_in_range` tried each
  reservable port once and treated every bind failure alike — release the port, try the next — so
  after walking the whole span it answered `media-port pool exhausted (limit 10001)` on a range that
  was almost entirely free. The real errno was never logged anywhere.

  Only `EADDRINUSE` is a property of the *port*; it means another process on the host holds it and
  the next port can still work, which is the whole reason the loop retries. Every other failure is a
  property of the bind and no other port can fix it: `EMFILE`/`ENFILE` (no descriptors left),
  `EADDRNOTAVAIL` (the bind address is not assigned to this host), `ENOBUFS`, `EACCES`. Those now
  release the port and return `DatapathError::Bind` immediately, so the controller reads
  `endpoint bind failed: Too many open files (os error 24)` and the engine's existing control-error
  warning logs that reason. It also stops spending up to 10,001 failed `socket()` calls on the
  call-setup path to reach the same answer.

  The descriptor case is the one this was hiding. A container inherits a 1024 soft limit, nothing
  raises it, an idle daemon holds 12 descriptors and a plain relay call binds four sockets, so a node
  runs out at roughly 253 concurrent calls — and the operator was told to widen a port range that was
  never the constraint. `alloc_specific_on` already returned bind errors as-is, so the two allocation
  paths no longer disagree about the same failure.

  `PoolExhausted` keeps its real meaning: every port in the span is reserved or held. The skip
  behaviour, which existed only in a doc comment, now has a test.

- **A call on hold is no longer reaped for being quiet.** The idle sweep took the latest accepted
  packet across a call's endpoints against one global `--media-timeout-secs` (default 30) and the
  engine parsed the SDP direction attribute nowhere, so hold — the most common mid-call operation on a
  PBX, and precisely the state in which both parties legitimately stop sending — was torn down after
  30 s with a `media_timeout` event while the user was still holding the handset. Park and queue are
  the same state and fail the same way.

  A dead media path and a held call are *identical* at the packet layer; only the SDP tells them
  apart. RFC 3264 §8.4 defines hold as an offer marked `sendonly` (answered `recvonly`), or `inactive`
  when both ends hold it, and is explicit that the holding party *"MAY send media (e.g., music on
  hold) or MAY send nothing"* — so `sendonly` guarantees a packet no more than `recvonly` does, and a
  per-direction flow analysis would still have reaped the commonest hold of all (a handset that marks
  the stream `sendonly` and then simply stops transmitting).

  The engine now parses the direction attribute (RFC 4566 §6 / RFC 8866 §6.7, media-level winning over
  session-level) on every offer, answer and `reoffer`, records it per party, and measures a call where
  **either** party has taken the stream off `sendrecv` against a new `--held-media-timeout-secs`
  (default 7200, `0` = never) instead. An unhold re-offer re-arms the short timer — including one that
  carries no direction attribute at all, which is what RFC 4566 §6 says `sendrecv` means. Everything
  else is unchanged, down to the endpoint set read, so a held call carrying music-on-hold refreshes
  its own ceiling like any other and a `sendrecv` call that goes silent still reaps at 30 s.

  A conference seat that joined `recvonly` or `inactive` — a listen-only webinar attendee — is treated
  the same way on the same sweep.

  The gate is not weakened: the direction attribute only selects *which ceiling* applies and never
  makes a packet acceptable. Liveness is still claimed only for media that cleared the source gate
  and, where there is crypto, SRTP authentication.

- **A restored (HA) call keeps the short ceiling.** Neither party's direction is carried in the
  checkpoint — the standby never saw either SDP — so both default to `sendrecv` rather than a call
  being granted the long held budget on a guess. A re-offer after the restore corrects it.

- **`docs/cookbook/playback.md` shipped the bug as the recipe.** The ducking example started a hold
  bed with `"repeat_times": 0` and printed `"duration_ms": 45000` in its own reply — which is the
  file's single-pass length, not a bed. The example now uses `"inf"`, and the prose one screen below
  that contradicted it is corrected.

- **`play_dtmf` reports failure when it has nowhere to send the digits.** The media actor already
  refused a leg with no negotiated RFC 4733 `telephone-event` payload type — there is nothing to
  carry the events on — but it returned a bare `bool` that the actor loop dropped, and the engine
  answered the verb from whether the control message reached the mailbox. So the call was accepted,
  `ok` went back, and nothing was put on the wire.

  On a PBX that is a feature code forwarded to a carrier's voicemail, an attended-transfer helper, or
  a flow step navigating a remote menu — and a silent no-op there reads as the far end ignoring the
  digits, which is the worst place for it to look like someone else's fault.

  The verb now awaits the actor's verdict through a `oneshot`, exactly as `stop_media` and
  `set_play_gain` already do, and answers
  `play_dtmf: no telephone-event payload type negotiated toward this leg`. The actor's outcome also
  separates that case from an unusable digit string, which used to be the same `false`.

  In-band (Goertzel) generation as a fallback remains out of scope: handsets and the trunks this
  targets negotiate RFC 4733.

- **A secure offerer's SDES key was forwarded to the callee, and the offerer was answered in the
  clear.** On the two-party `offer`/`answer` relay the engine had no key of its own toward the
  caller, so `near_security` could only ever say "plaintext" or "unchanged". The result, on any
  `RTP/SAVP` offer:

  - the offer presented to the **callee** carried the **caller's own `a=crypto`**, handing a third
    party the caller's SRTP key;
  - the answer presented to the **caller** was `RTP/AVP` — downgrading the very caller whose key had
    just been forwarded.

  Neither was reported anywhere: the control plane answered `ok` and both legs' counters read healthy.

  The engine now mints its own SDES key for the caller at `offer`, advertises **that** key in the
  answer (never echoing the caller's back), and terminates the caller's SRTP on a crypto bridge —
  the exact mirror of the existing secure-callee bridge, with the endpoints and the crypto ops
  swapped. The offer the callee receives is plaintext `RTP/AVP` with no keying at all.

  An `RTP/SAVP` offer carrying no usable `a=crypto` is refused (`secure-offerer-unkeyable`) rather
  than bridged in the clear.

- **A secure `answer_local` leg could emit comfort noise in the clear** in the window between being
  promoted and being keyed. `answer_local` promotes the media actor and *then* sends it the
  `SecureLeg`, so the actor is briefly running, ticking and unkeyed — and a single-leg IVR's idle
  egress is a continuous comfort-noise stream produced by the playout tick with no ingress needed. On
  a secure offerer that stream could start before the key landed.

  The promoted actor now starts **gated** when the offerer is secure, at construction rather than by
  a control message — a message would race the very tick it is meant to beat. Pinned by a
  deterministic test: without the gate, 50 plaintext datagrams escape in 50 ticks.

  Found by a parallel test run, not by inspection; the equivalent end-to-end probe passes on an idle
  box, which is why the pinning test drives `MediaCall` directly.

- **The conference actor drained its staged events only on the packet arm**, so an event raised by a
  tick or by a control op was stranded until a participant happened to send media — and a room where
  nobody is sending is exactly the room a lone-participant announcement plays into. It now drains on
  all three arms.

### Added

- **A recorded prompt can play until it is stopped** — `"repeat_times": "inf"` on `play_media`. Hold
  music, queue music and park music all play for an unbounded time, and until now only a *tone* could:
  `repeat_times` was a pass count that `PcmPlayer` clamped with `.max(1)`, so the only way to
  approximate a bed was a large finite count plus a controller-side timer to re-issue the play when
  `PlayFinished{Completed}` arrived, which leaves an audible gap at every re-issue.

  The spelling mirrors the `*inf` suffix a tone cadence has always taken, so "endless" is one word
  everywhere in the contract. An endless play's accept carries **no** `duration_ms` — there is none to
  report — exactly as an uncapped `*inf` tone already did, and it ends only on `stop_media`, on a
  `duration_ms` cap, or with the leg. It never reports `completed` on its own.

  A body it can never advance in (no samples, or `start_pos_ms` at or past the end) is exhausted
  immediately and reports a zero duration rather than "endless" — otherwise the accept would promise a
  bed that plays no sample and never finishes.

  The NG/bencode front-end keeps rtpengine's integer `repeat-times`: that wire is rtpengine's, and it
  has no spelling for an endless play.

- **Runtime decoded-audio recording** — `start_recording` with `format: "wav"`, which streams
  **decoded** audio to a file and completes with a new `Event::RecordingFinished` naming it.

  Neither of the two recorders that already existed is a voicemail message. `start_recording` wrote a
  pcap of the **raw wire packets** — any codec, undecoded, and refused outright on a secure or
  WebSocket-bridged call — which is an audit artefact nobody listens to. The offer/answer
  `record_call` flag does write decoded WAV, but it is set at offer/answer time rather than at a point
  in the call the controller chooses, it needs two legs (it is *structurally* unreachable on an
  `answer_local` call: `promote_to_processing` hardcodes `record_path = None`), it accumulates the
  whole call in `WavRecorder`'s in-memory `Vec<i16>` — roughly 115 MB per hour per direction at 16 kHz
  — and flushes once at teardown with no event at all, so a hard task abort loses the file.

  A voicemail box needs all four of the things neither has: start at a moment the controller picks
  (after the beep, not at answer), decoded audio, a single leg, and a signal that the file is
  complete.

  The media path is untouched. A recording attaches the **same** `MediaSink` a WebSocket tee does,
  onto the same post-decode fan-out, feeding the same shared frame assembler — which already
  interleaves two legs, hands off over a bounded channel and recycles its buffers with no per-frame
  allocation, and whose frames are little-endian 16-bit PCM, i.e. exactly a WAV `data` payload. So the
  only new per-frame code is a file append.

  **All of the stop-condition policy lives in the writer task, off the media path**: `max_duration_ms`
  (truncated to a whole sample frame, so a 60-second limit writes 60 seconds rather than 60.02) and
  `silence_ms` (the existing `EnergyVad`, on a per-sample mean square so it means the same thing at
  8 kHz and 16 kHz) both read bytes the writer already holds. Asking for either costs the per-packet
  path nothing.

  Details worth knowing:

  - The header is written first with both sizes zero and fixed by seeking back at close, so a writer
    killed mid-recording leaves a *valid* WAV declaring zero samples rather than a corrupt file.
  - `RecordingFinished` is emitted only after that finalize and flush, which is the entire reason the
    event exists — a consumer that acts on it never reads a half-written file.
  - **The stop is the detach.** Dropping the sinks drops the last reference to the frame assembler,
    which closes the writer's input, which makes it finalize. There is no kill signal to race the
    finalize, and the writer is never aborted. A call torn down under a recording ends it the same
    way, reporting `call_ended` — which is the *normal* way a voicemail message ends.
  - The output file is opened before anything is promoted or attached, so a bad path fails the verb
    with the call untouched rather than surfacing minutes later as a `RecordingFinished{Error}`.
  - A new `PromotionReason::AudioRecording` holds the call in a **processing** pipeline. The existing
    `Recording` variant is a *relay-only* hold (a pcap never decodes); sharing it would let stopping
    one demote the other's pipeline out from under it.
  - Unlike the pcap form, this works on a secure **transcoded** call — it taps after decryption and
    decode. A secure crypto *bridge* and a WebSocket-takeover call still have no post-decode audio and
    are refused.

- **An egress tap on the media pipeline** (`MediaControl::AddEgressFork` / `RemoveEgressForkTagged`),
  fed from exactly the point the echo canceller's far-end reference is, for the same reason: that is
  the definition of what a party hears, whatever produced it. It is what `direction: "egress"` records,
  and on a single-leg IVR call it is the only way to capture the engine's own audio — there is no
  second party whose ingress it would be.

- **A decoded-prompt cache**, so a bed played to many callers is decoded once. Every `play_media` on
  a file used to do a fresh `tokio::fs::read` (the whole file), a fresh RIFF parse (allocating and
  filling a `Vec<i16>` sample by sample) and a fresh downmix (a second `Vec<i16>`) — three
  allocations proportional to prompt length, on every call. A queue with thirty waiting callers plays
  the same hold music thirty times; an office PBX plays the same handful of prompts thousands of
  times a day.

  `PcmPlayer` now holds its samples as `Arc<[i16]>` rather than `Vec<i16>`. Nothing ever mutated that
  buffer — the cursor state was always separate — so N players over one prompt is one buffer and N
  cursors, and `Clone` became O(1) as a side effect.

  Keyed by path **plus modification time and size**, so re-recording a prompt takes effect on the
  next play with no cache-clearing step. That is deliberate: an operator who re-records a greeting
  and keeps hearing the old one has no way to tell a cache is why.

  Bounded in bytes and evicted least-recently-used (`--prompt-cache-bytes`, 64 MiB default, `0`
  disables). A prompt larger than the whole budget is played but never cached, since caching it would
  evict everything to hold one entry the next prompt immediately evicts. Inline blobs and fetched
  URLs are not cached — a blob is different bytes per request by construction, and a URL's freshness
  is not this engine's to decide.

  **Measured** (criterion, `playback_bench/prompt_load`): a 1 s 8 kHz prompt costs **478 ns** to
  decode and **12.8 ns** to serve from cache (~37×); a 30 s one costs **20.4 µs** against the same
  ~13 ns (~1600×). A call-setup cost, not a per-frame one — but it is what a queue multiplies by its
  depth.

- **G.711 and extensible WAV prompts.** The reader accepted only `WAVE_FORMAT_PCM` at exactly 16
  bits, so A-law (tag 6) and µ-law (tag 7) — the two formats a telephony prompt most often arrives in
  — were refused outright, as was `WAVE_FORMAT_EXTENSIBLE` (0xFFFE), which is what most modern
  encoders emit *even for ordinary 16-bit mono PCM*. G.711 decodes through the same tables the codec
  uses, so a prompt loaded from a µ-law file is bit-identical to the same audio arriving on the wire;
  the extensible container is resolved to its real format through the `SubFormat` GUID.

  The reader also now holds the `data` chunk undecoded until `fmt ` has been seen. RIFF does not
  require `fmt ` to come first, and with more than one sample width the payload cannot be interpreted
  before the format is known.

- **Audio can be played into a conference room, and a room can be recorded.** Neither was possible:
  every media verb resolves through the call registry, which a conference never enters, so
  `play_media` and `start_recording` against a room id answered `unknown call`. A room's audio could
  only ever come from its RTP participants.

  A PBX conference announces joins and leaves, plays music to a lone participant, says "this
  conference is being recorded", and is recorded on request.

  Five verbs: `conference_play`, `conference_stop_play`, `conference_set_play_gain`,
  `conference_start_recording`, `conference_stop_recording`. All additive — `Command` is
  `#[non_exhaustive]`.

  **Playback rides the mixer's existing `external` input**, which is exactly the seam for it: summed
  into the room total so everyone hears it, and mixed-minus-self against nobody, so an announcement
  is never treated as a participant's own audio and subtracted back out. Up to four at once through
  the same `OverlayBus` a leg's overlays use, each with its own `play_id` and its own
  `PlayFinished` — correlated by `conference_id`, with `call_id` empty rather than smuggling a room
  id into a field that means something else.

  **A running playback keeps its own rate and the room converts.** A room mixes at 8 kHz while
  everyone is narrowband and moves to 16 kHz when a wideband participant joins or a bridge is added;
  rebuilding a `Playback` at the new rate would mean restarting it, cutting an announcement off
  mid-word because somebody joined.

  **A room recording taps the listener mix** — what a listener hears, bridged audio and announcements
  included, which is the useful definition of "record the conference"; the participant-only mix that
  feeds a bridge deliberately excludes bridged audio. From there it is the call recorder's machinery
  unchanged, so a room recording produces the same file and the same `RecordingFinished`. It is
  pinned to 16 kHz for its lifetime and the *room* converts into it — a room that goes wideband
  mid-recording would otherwise change sample rate inside one WAV, which no player handles.

  **Measured** (criterion, `mixer_bench/mixer_room_playback_20ms`): the announcement costs ~10 ns per
  tick at 8 kHz and ~18 ns at 16 kHz, flat in participant count — one extra `i32` add per sample,
  against a 3-party 8 kHz tick of ~101 ns.

- **The control-plane shared secret can come from a file** — `--control-secret-file <PATH>`, the
  `SIPHON_RTP_CONTROL_SECRET_FILE` environment variable, or a `control_secret_file` config key. It
  was `SIPHON_RTP_CONTROL_SECRET` only, and there was no `*_FILE`-style option anywhere in the tree.

  A compose stack that generates its secrets at first start into a volume reads its environment files
  **on the host, before any container runs**, so a generated secret cannot reach an environment
  variable without a wrapper shell — which then puts it on a command line or in a shell's process
  environment. The `*_FILE` convention (the Postgres image's, most visibly) is the standard answer.

  Neither form reaches argv. Surrounding whitespace is trimmed, including the trailing newline every
  tool that writes a secret adds.

  Two refusals rather than silent behaviour, both because the failure they prevent is invisible:

  - **A file plus `SIPHON_RTP_CONTROL_SECRET` is a fatal startup error.** They would be different
    secrets in every case worth worrying about — a stale variable in a unit file beside a freshly
    provisioned volume — and quietly preferring one means the controller authenticates against a
    secret the operator did not think was in use.
  - **An empty or whitespace-only secret file is refused.** Reading it as "no secret" would turn
    authentication *off* on a node provisioned to require it, which is exactly the failure the option
    exists to prevent.

  `control_secret_file` is the one secret-adjacent key the config file accepts, and only because it
  names a **path** rather than carrying the secret.

- **An SDES-SRTP caller can reach an IVR, an announcement, an echo test or a voicemail box.**
  `answer_local` refused a secure offerer outright (`secure-offerer-unsupported`), so a TLS/SRTP desk
  phone could not reach any of them.

  The *answer* was always correct — `answer_local` writes A's answer itself and already minted the
  engine's own `a=crypto` — and it was the **media path** that had nothing behind it, which is why
  refusing was the right call at the time: answering keying no path backs is worse than refusing.

  The single-leg pipeline now holds its own `SecureLeg`, exactly as a conference seat and a WebSocket
  takeover leg already did. The shape is its own and needed a method of its own: a single-leg call's
  two directions face the *same* caller on the *same* endpoint, and the caller is the secure side, so
  each direction both decrypts what arrives and encrypts what leaves. The two-leg method keys
  A-plaintext/B-secure and would have left an IVR that decrypted the caller and answered it in the
  clear.

  `resolve_ws_takeover_security` becomes `resolve_offerer_security` and no longer takes a `takeover`
  flag: it reads the offerer's SDP and nothing else. Which media paths can *honour* a resolved
  posture is the caller's business.

- **A secure caller can reach a plain callee** on the two-party relay — the topology the cookbook
  described as "not yet wired". Same-codec, over the crypto bridge, so it costs no decode or
  re-encode.

- **A relay capacity harness** (`siphon-rtp-loadgen`) — boots the engine on the real userspace UDP
  datapath, establishes N plain relay calls through the engine's own control surface and drives real
  RTP through all of them. It exists because nothing in the tree had ever load tested the datapath:
  the leak soak drives **one** session at a time and sends **zero** RTP packets, so a leak check was
  standing in for a capacity test.

  It reports **engine CPU microseconds per relayed packet** rather than "N calls worked" — the latter
  says only that the box was not saturated, where a per-packet cost is saturation-independent and is
  the one figure a sizing table can honestly be derived from. Unpublished and not a workspace binary,
  so it reaches neither `cargo install` nor the runtime image, and it adds no new runtime dependency.

- **Two operator pages.** [Capacity & sizing](docs/capacity.md) carries the measured per-packet costs
  for two hardware classes, the arithmetic to size any box from them, and a profile of where the
  kernel time goes. [Performance & tuning](docs/performance.md) carries the knobs in the order they
  are worth turning, each with the measurement that justifies it and a way to confirm it did
  anything — including the file-descriptor ceiling that caps a node at roughly 250 calls on a default
  1024 soft limit and fails as bind errors naming nothing, and the connection-tracking exemption worth
  about a tenth of relay CPU for two rules and no code.

### Changed

- **`Event::MediaTimeout` gains `reason`** (`no_media` / `held_too_long`), so a controller can tell
  "the media path died" from "nobody came back to a held call". An ICE or consent failure reports
  `no_media`. The end-of-call `CallSummary` CDR records the same distinction (`media_timeout` /
  `held_timeout`).

  **Breaking (Rust API).** `Event` is `#[non_exhaustive]` at the enum level, which does not make
  adding a field to an existing variant additive: a consumer destructuring
  `Event::MediaTimeout { call_id, from_tag }` without `..` must add the field or `..`. The JSON wire
  stays backward compatible — an older consumer ignores the added key.

- **`Command::PlayMedia.repeat_times` is now `Option<PlayRepeat>`** rather than `Option<u64>`.

  **Breaking (Rust API).** A controller constructing the variant passes
  `repeat_times.map(PlayRepeat::Times)` (or `PlayRepeat::Forever`). The JSON wire is **unchanged for
  every existing message**: a number still deserializes as a total play count and `0` still means
  once, so nothing a controller sends today changes meaning.

  `PlayRepeat`'s serde is hand-written rather than `#[serde(untagged)]`: untagged would accept any
  string as `Forever`, so a typo would silently become an endless bed on every caller. A value that is
  neither a non-negative number nor `"inf"` (case-insensitive) is a parse error naming both forms.

- **`Command::StartRecording` and `Command::StopRecording` grew fields**, and `CmdResult::Ok` gained
  `recording_id`. `format` absent still means `pcap`, so every existing message keeps its meaning and
  the NG/bencode front-end (which has no spelling for anything else, and no event rail to carry a
  completion) is unchanged.

  **Breaking (Rust API)**, for anything that constructs those variants or `CmdResult::Ok`
  exhaustively. The JSON wire stays backward compatible.

- **The published relay cost figure described a code path no packet takes, and the conclusion drawn
  from it was wrong in the direction that matters for capacity.** `README.md` said the relay rewrite
  is "~8 ns/packet … the CPU is never the relay bottleneck", benchmarking
  `parse → re-originate SSRC/seq → write_packet`. The shipping relay never calls `write_packet`: it
  forwards the received bytes verbatim. The measured end-to-end cost with sockets is **~7–9 µs per
  relayed packet**, about 70 % of it kernel time — three orders of magnitude from the published
  number, and anyone who sized a deployment against the old line has a wrong figure in their planning.

  The packet handling really is free; that was never the error. Profiled at 100 000 pps the engine's
  **own** relay logic — flow lookup, signalled-source gate, latch check, RFC 3550 §A.1 loss counter —
  is **0.04 %** of the cost and Tokio is 0.15 %. Which is the substantive point: there is no userspace
  optimisation available on this path, and no criterion bench of the packet handling can move a
  capacity number however fast it gets.

- **The claimed criterion CI regression gate did not exist.** `README.md` said every hot path carries
  "a CI regression gate (>10 % over the committed baseline fails the build)". There are no committed
  criterion baselines in the tree and CI only compile-checks the benches. The real gate is
  iai-callgrind **instruction counts** on three benches against the pull request's own base, which is
  deterministic on a shared runner in a way wall-clock figures are not. The text now describes that.

- **The datapath page told every operator to size around transcode CPU**, which is right for a
  transcoding node and leaves a relay-only node with no guidance at all. It now separates the two and
  names the limit that in practice binds a relay node before either kind of CPU does.

### Not done, and refused rather than half-done

- **DTLS-SRTP (WebRTC) on `answer_local`** still needs a WebSocket takeover. It requires the full ICE
  agent attached to the promoted (`Redirect`) leg so the handshake can be gated on the selected pair
  (RFC 8445 §12), plus the pending-key plumbing that goes with it. It is refused with
  `secure-offerer-unsupported`, naming DTLS, rather than answering a fingerprint no media path backs.

  For the same reason the ICE rewrite on `answer_local` stays scoped to a takeover: un-gating it
  would re-originate ICE credentials on a leg that runs no agent — half a fix, and the half that
  hides the other.

- **Both parties secure** (a transcrypt between two different keys) and **a codec mismatch on a
  secure caller** both need the caller's `SecureLeg` threaded into the transcoding pipeline's
  A-facing directions. Each is refused with `secure-offerer-unsupported`, naming which case it is,
  rather than answering `ok` and relaying the caller's audio undecrypted or unencrypted.

- **A DTLS-SRTP offerer on the two-party relay is unchanged.** Terminating one needs the engine's own
  `a=fingerprint` in the caller's answer plus a full ICE agent on its leg, and refusing it outright
  would break `dtls: off` — the rtpengine directive that legitimately downgrades such an offer. Its
  behaviour is kept byte for byte; only the SDES path moves.

- **A restored (HA) call treats the caller as plaintext.** A secure *offerer*'s keying is not in the
  checkpoint, and inventing a key the peer never received would be worse than the honest default.

- **An `io_uring` datapath backend.** Measured rather than assumed, and the answer is
  hardware-conditional: against an `epoll` control arm at 50 pps per socket it was about 9 % *more*
  expensive per packet on a modern desktop part and 13–18 % *cheaper* on a virtualised Skylake host
  with page-table isolation and IBRS active. On both hosts it cut kernel crossings by roughly a
  **thousandfold**. That is the finding — the cost is the work *inside* the kernel, not the boundary
  crossing to reach it, so removing the crossing only pays where mitigations have made it expensive.

  An implementation therefore has to sit behind a runtime-selectable backend or it regresses the hosts
  that needed it least, and it would inherit the signalled-source gate and the SSRC latch, which are
  not yet shared as a backend-independent decision path. The experiment ships as an example with
  `io-uring` as a **dev-dependency only**; the backend does not.

- **`recvmmsg`/`sendmmsg`**, recorded so it is not proposed again. They batch datagrams on *one*
  socket, and each media socket carries one stream at 50 pps — one packet every 20 ms, so there is
  never a second packet queued to batch with. It would return a single message per call, identically to
  `recv_from`, unless you block waiting for a second one, which costs up to a full packetisation
  interval of added latency. One socket per endpoint is forced by SDP, so the traffic cannot be
  concentrated to make batching work.

## [0.5.3] — 2026-09-12

A re-offer handed the other party the re-offering party's own media port, so a call went one-way the
moment either side re-INVITEd with a new address.

### Fixed

- **A re-offer presents the leg facing the party it is delivered to.** `reoffer` rewrote the SDP with
  the near leg — the offerer's own socket — but the controller forwards that SDP to the *other*
  party. When A re-INVITEd from a new RTP port, B was told to send into A's leg, from an address the
  near source gate correctly refuses, so A heard nothing for the rest of the call while B heard A fine
  and every counter looked healthy. A re-offer from A now presents the far leg exactly as the original
  offer did (RFC 3264 §8: a subsequent offer modifies what its recipient last received): endpoints and
  advertised address, RTCP port, the far leg's ICE candidates, `m=text`, the engine's own SDES key or
  DTLS fingerprint on a secure far leg (`a=setup:actpass` with an unchanged fingerprint, RFC 8842
  §5.5), and the `rtcp-mux` directive, codec policy and `replace` the offer applied. `offer`, `answer`
  and `reoffer` now build their SDP through one per-leg presentation, called with the leg their output
  is delivered to, so the three can no longer drift apart.

  The same mistake reached secure RFC 4103 text: B was re-presented the SDES key that protects the
  engine's text toward A. It now gets the far text key it was given at offer.

- **B can re-offer.** A re-offer carrying the call's `to_tag` was refused as `unknown call`, and so was
  A's answer to it, which left the controller forwarding both SDPs unrewritten — both parties signalled
  around the anchor. `reoffer` now resolves the re-offering party by tag, records B's new address on
  the far leg and presents A the near leg as the answer did; A's answer arrives with the tags reversed,
  is accepted only while B's re-offer is outstanding, re-wires the media path and presents B the far
  leg. Each party stays on its own codec, so a session refresh from B on a transcoded call stays a
  transcode. A re-offer from B that drops the far leg's SRTP keying is refused rather than bridged in
  the clear.

- **`received_from` moves with a renegotiation.** A re-offer's hint — and A's answer to a re-offer
  from B — replaces the re-offering party's stored one, so an app that changes network is gated on its
  new public address instead of *(old public IP, new port)*. B's hint is now stored at answer as well,
  so a later renegotiation that omits it keeps gating a NATed B on its public address rather than the
  private `c=` it signalled.

  **Observable to a controller:** the re-offer SDP carries the other party's leg (the fix), and a
  `reoffer` or `answer` that used to fail with `unknown call` / `from_tag mismatch on answer` for an
  exchange started by B is accepted. No verb, field or type changed.

- **A renegotiation keeps the DTLS association rather than restarting it.** Completing one re-runs the
  answer on a live call, and that registered the DTLS bridge again from nothing: the keyed leg was
  dropped and the engine sat waiting for a handshake the peer — told by the unchanged fingerprint to
  keep the association it has (RFC 8842 §5.5) — has no reason to start. Every renegotiation of a
  DTLS-SRTP call (a session refresh, a hold, an ICE restart) therefore ended its media, while the
  control plane reported the answer applied and every counter stayed healthy. The association is kept
  and re-pointed instead — source gates, the plain peer's address, and, on a non-ICE leg, the DTLS
  peer's; ICE still owns that address on a leg running an agent (RFC 8445 §12). A changed peer
  fingerprint or engine role is still a *new* association (RFC 8842 §3.1) and still handshakes. A DTLS
  leg whose media goes through the transcoding pipeline is re-keyed with the same leg, since the actor
  holding it is rebuilt by that same answer. Re-registering also *detached* the displaced handshake and
  record-drain tasks instead of aborting them, leaving them running against the endpoint for the life
  of the process; they are retired now.

- **SRTP keeps its rollover across a renegotiation.** The rollover counter belongs to the stream, not
  the key: both ends estimate it from the sequence numbers they have seen (RFC 3711 §3.3.1). Rebuilding
  a leg from its keys alone restarted both counters at 0 while the peer's kept counting, so every
  packet after the first sequence wrap authenticated against the wrong index. A call that had run past
  a wrap — about 21 minutes at a 20 ms ptime, well inside session-timer territory — went silent in both
  directions on its next re-INVITE. The live leg's rollover is now carried into the rebuilt one on all
  three secure paths (the SDES bridge, the secure transcode actor, and both legs of a secure RFC 4103
  text stream), including across a re-key, which does not restart the stream's packet index either.

- **A transcoding DTLS call answers each party with its own codec.** The answer-side codec presentation
  covered the plaintext and SDES transcode pipelines but not the DTLS one, so a WebRTC leg answering a
  different codec had that codec relayed back to A — one A never offered and never receives, because
  the engine transcodes (RFC 3264 §6).

- **The engine's own codec attributes land in the attribute region.** `force_answer_codec` emitted
  `a=rtpmap` / `a=fmtp` / `a=ptime` straight after the `m=` line, so on a section whose `c=` is
  media-level they landed ahead of it — the RFC 4566 §5 ordering defect fixed elsewhere in 0.5.1, in
  the one emitter that runs *after* the rewriter. A strict parser reads such a section as having no
  connection address at all.

## [0.5.2] — 2026-09-10

The long-tail echo canceller could not span an echo path longer than 512 ms on a wideband leg, which
is inside the range a relayed call to a mobile actually returns in.

### Changed

- **The long-tail ceiling is 1000 ms, at both media rates.** `echo_delay_search_ms` read as a tail
  (`echo_long_tail` set) now accepts 16–1000 ms instead of 16–512. The tap cap behind it rises from
  8192 to 16384 samples and the MDF partition cap from 64 to 128 with it — the two are tied by a
  static assert precisely so one cannot move without the other.

  The old ceiling was derived from the tap cap at the wideband rate, and that is the defect: a tap
  cap is a *sample* count, so a millisecond ceiling pinned to it is worth half as long at 16 kHz —
  the rate every speech model wants, and the one the voice-AI guidance recommends. The same mistake
  had already been made once at 4096 taps, where the wideband leg ran out at 256 ms; raising it to
  8192 moved the wall to 512 ms without removing it. The ceiling is now stated as a duration both
  supported rates can serve, so it means the same thing whichever rate a leg negotiates.

  Past the tail the filter has no taps covering the echo, so it cancels nothing there while running
  without error and reporting healthy from every accessor and counter — on a voice-AI bridge that
  surfaces two components away, as an agent that hears its own returning voice, classifies it as
  speech, and interrupts itself. On the regression fixture a 560 ms echo measures **−0.6 dB** ERLE
  against a 512 ms tail (marginally worse than not cancelling) and **33.4 dB** against a 1 s one.

  **Observable to a controller:** an offer with `echo_long_tail` and `echo_delay_search_ms` between
  513 and 1000 flips from rejected to accepted. Nothing that was accepted before changes behaviour,
  and no leg pays anything more unless it asks for a longer tail — the caps are validation only and
  never size an allocation.

- **Cost figures at the new ceiling, measured rather than scaled.** A 1 s tail is ~11.5× the 64 ms
  residual tail's per-frame work (~207 µs at 8 kHz, ~463 µs at 16 kHz per 20 ms frame) against ~6×
  at 512 ms, and per-leg canceller state goes 238 KiB → 424 KiB. **A deployment enabling a longer
  tail should re-measure its concurrency ceiling**: the worst corner is now ~2.3 % of a core per
  call rather than ~1.2 %.

  This also corrects a figure the 0.5.0 entry, the control reference and the cookbook all published:
  per-leg long-tail state was quoted as ~96 KiB, roughly half the truth, because the estimate counted
  the filter weights and missed the equally sized `x_spectra` array the MDF holds for the partitioned
  far-end spectra. It is now measured by a test rather than estimated, and the growth is affine
  (~45 KiB of rate-fixed scratch plus ~6.0 KiB per partition), not proportional.

### Added

- **`siphon-rtp-proto` exports the accepted echo bounds** — `ECHO_DELAY_SEARCH_MS_MIN`/`_MAX` and
  `ECHO_LONG_TAIL_MS_MIN`/`_MAX`. The engine reads them instead of restating the digits, and a
  controller should validate against them rather than hardcoding a range.

  The bounds are enforced in two places — the engine refuses an out-of-range value per offer, a
  controller wants to refuse it once at config load — and duplicating the number is how the two came
  to disagree: a controller checking both readings against one 16–1000 range accepted a long-tail
  profile the engine refused on every call, so the node started healthy and then failed everything.
  The two pairs are kept separate even though all four values currently coincide, because they bound
  different things and have already diverged once.

## [0.5.1] — 2026-09-08

Every attribute the engine adds to a media section was emitted ahead of that section's `c=`, so an
offer whose connection line sits at media level came back malformed and a strict peer rejected the
body outright.

**A patch.** `siphon-rtp-proto` is untouched — no verb, event, field or type changed — so a controller
floating on `^0.5` needs no work to take it, and the internal path-deps pinned at `"0.5.0"` still
caret-match, keeping the bump to the one workspace line. Nothing about what the engine accepts,
decrypts or forwards moves.

**Two behaviour deltas on the wire, both presentation-only.** A media description the engine
re-originates now comes back in RFC 4566 §5 order rather than with the engine's own attributes at the
`m=` line; and a fresh `a=rtcp` is no longer emitted when its port is the RTP port + 1, which
RFC 3550 §11 already makes the peer's default. An offer whose `c=` is at session level — the common
shape, and the one that was already correct — is emitted byte-for-byte as it was before, which a
test pins exactly.

### Fixed

- **Every attribute the engine adds was emitted ahead of the media section's `c=`, so an offer with
  a media-level connection line came back malformed.** RFC 4566 §5 fixes the order inside a media
  description — `m=`, `i=`, `c=`, `b=`, `k=`, then `a=` — and the rewriter pushed everything it
  contributes (`a=rtcp`, `a=rtcp-mux`, the SDES `a=crypto` or the DTLS `a=fingerprint` + `a=setup`,
  `a=ice-mismatch`, and the whole re-originated ICE block) directly after the `m=` line. That is
  indistinguishable from correct for an offer whose `c=` is at **session** level, because nothing
  then sits between `m=` and the attribute region — and every SDP fixture in the tree was that shape,
  which is why the arm emitted in this order for as long as it has existed without a test noticing.
  §5.7 permits the connection line at media level equally, and an offer carrying no session-level
  `c=` has no other choice; on those, each of those attributes landed ahead of it. A peer that stops
  accepting `c=` once the attribute region has begun then reads the audio stream as having no
  connection address at all and rejects the body, which is a lenient-versus-strict split rather than
  a regression: the same SDP is accepted by most of the world and refused by some.

  The text arm had the same shape — `TextRewrite::AnchorSecure` pushed the engine's `a=crypto`
  straight after the `m=text` line — and so did `apply_codec_policy`, which inserts an `a=rtpmap` per
  added codec and runs on the rewriter's *output*, so it would have put an attribute back ahead of a
  connection line the rewriter had just placed correctly on every `codec-transcode-X` offer.

  A section the engine re-originates (the audio section always; a text section when it is anchored or
  declined) is now emitted in §5 order, whether the misordering would have been the engine's own or
  the offerer's: the engine rewrites that section's port, transport and connection address, so it
  must not hand a strict parser a body it knows is malformed. A section it does **not** anchor —
  `m=video`, and `m=text` under `TextRewrite::None` — is still copied through line for line.

  Nothing about which attributes are emitted, what the engine accepts, or what it forwards changes;
  only where those attributes sit within their section.

- **The `a=rtcp` attribute is no longer emitted for a port the peer derives anyway.** RFC 3550 §11
  puts RTCP on the RTP port + 1 absent any signalling, and RFC 3605 §2.1 defines the attribute to
  carry a port that is *not* that, so restating the default was a line of noise on every non-mux
  anchor. The engine still emits it whenever the pair it was allocated is not adjacent — the port
  allocator has no obligation to hand out adjacent ports — and still rewrites in place an `a=rtcp`
  the offer itself carried, at any port: stating the default explicitly is legal, and dropping a line
  a peer asked for is a bigger edit than the redundancy costs.

## [0.5.0] — 2026-09-07

The echo canceller silently did nothing on a leg whose far party was more than 128 ms away, and
nothing anywhere said so. On a voice-AI bridge that surfaced two components away, as an agent
interrupting itself on a caller who had said nothing.

**A minor, not a patch.** `siphon-rtp-proto` gains three additive fields — `echo_delay_search_ms`,
`echo_long_tail`, `echo_residual_suppression` — so a controller floating on `^0.4` does **not** pick
this up and must move to `^0.5`. Nothing was removed or renamed and every new field defaults to the
previous behaviour, so a controller that ignores all three sees an engine that behaves as before
apart from the wider default search window. The internal path-deps move from `"0.4.0"` to `"0.5.0"`
with it, which a patch cut did not need.

**One behaviour change to be aware of.** The bulk-delay search window defaults to 256 ms instead of
128 ms, which doubles the estimator's per-leg state and the audio it needs before its first lock
(~0.8 s → ~1.5 s of far-end-active audio at 16 kHz). A leg whose echo was already inside 128 ms
cancels exactly as before, one lock later.

### Fixed

- **The echo canceller silently did nothing on a leg whose far party was more than 128 ms away.**
  The bulk-delay search window was sized for a handset plus a LAN, but the delay it has to span is
  not an acoustic loudspeaker→microphone path: the reference is what the engine sent *toward* a
  party and the echo arrives on that party's uplink, so the whole media path sits in the loop twice
  with the acoustic reflection in the middle. A wide-area hop is rarely the dominant term (tens of ms
  round trip); the carrier and mobile legs are, at conventionally 100–200 ms each way, which puts a
  mobile-behind-a-carrier echo past 200 ms and outside the window entirely.

  The failure was **quiet in every direction**. GCC-PHAT commits the tallest lag inside its window
  whatever that lag is, so an echo beyond the window does not yield "no lock" — it yields a lock on
  noise, after which the adaptive filter converges against a reference that is not the echo. The
  canceller was built, ran, allocated nothing, returned no error and emitted no log line at any
  level, so from outside "the estimator never located the echo" and "there is no echo on this leg"
  were the same observation. The only visible symptom was two components away: a voice-AI agent that
  starts a sentence, hears its own voice return on the uplink, has its VAD correctly call that
  speech, fires barge-in and **interrupts itself** — on a caller who said nothing.

  The default window is now **256 ms**, and the estimator's cap rises so 16 kHz can reach the 512 ms
  8 kHz already could. That cap is a *sample* count, so it was worth half as many milliseconds at
  16 kHz — the rate every speech model wants and the one the voice-AI guidance recommends, making
  the documented configuration the one with the least echo reach. The GCC block scales with it, or
  the longest lags would be dominated by circular wrap-around instead of the correlation, which is
  now a compile-time assertion rather than a comment.

### Added

- **`echo_delay_search_ms` on the offer/answer profile** — the bulk-delay search window per leg,
  because how far away the far party is, is a property of the deployment and not of the engine: a
  LAN softphone wants a narrow window and should not pay for more, and a leg reached through a
  carrier is broken without a wide one. Range 16–1000 ms, rejected outside that at the control plane
  where the controller can still see it; a value the negotiated codec rate cannot express is clamped
  down with a warning rather than refused, because dropping the canceller entirely would be strictly
  worse than a shorter window. Inert without `echo_cancellation`, and not settable over NG/bencode.

  It is a knob rather than a wider default because widening is not free. The estimation FFT is sized
  at ≥ 2× the window and rounded to a power of two, so crossing 256 ms at 16 kHz doubles both the
  estimator's per-leg memory and the audio needed before its first lock — measured at 1.54 s → 3.08 s
  of far-end speech, during which nothing is cancelled. On a bridge whose agent speaks first, that is
  the greeting.

- **The echo canceller can now veto a turn the caller never started**, which is the only way to stop
  a voice-AI agent barging in on its own returning voice. No speech detector can do this, and a
  better one would not help: the agent's voice coming back through a handset **is** speech, and
  nothing computable from the uplink alone separates it from a person. The signal that does separate
  them is the far-end reference — what we played, and when — and only the canceller holds it.

  `EchoCanceller::near_end_is_echo()` exposes that verdict, and the WebSocket bridge's turn edge now
  moves to *after* cancellation so the verdict describes the frame being judged rather than the
  previous one. Two subtleties are load-bearing and were found the hard way:

  - It is **not** `!double_talk_active()`. That flag reads `false` whenever the correlation is
    undefined — an unconverged filter, a silent far end, Geigel mode — so its negation claims "this is
    our own audio" in exactly the cases where the canceller knows nothing, and would silence every
    genuine interruption on the legs where cancellation is already failing. The verdict answers only
    on positive evidence and fails open in every uncertain case: it can quieten an agent, never a
    caller.
  - The verdict is latched across a whole **run** of detected speech, because the detector and the
    canceller stop at different moments — a detector holds speech through its hangover, and the echo
    outlives the audio that caused it by the bulk delay. Judging frame by frame let exactly those
    trailing frames through, and on the test fixture every single false interruption landed there and
    nowhere else. A run stays identified until the detector falls silent or the canceller produces
    positive evidence of a *talker*: a frame with real energy it could not predict from what we
    played.

  Two pieces of evidence feed it, because neither covers a whole utterance: the two-path detector's
  correlation (sharp, but only formed while the far end is currently active) and how much energy
  cancellation removed from the frame (which keeps working off the reference history after the far
  end falls silent). Measured on a nonlinear echo path, the fixture raises 9 false interruptions
  without the veto and 0 with it, while a caller talking over the agent still gets through in both —
  the point being that this is selective, unlike the blanket half-duplex an application can implement
  with no reference signal of its own.

  **Known limitation:** nothing can veto before the canceller has located the echo, because there is
  no estimate to correlate against — roughly the first 1.5 s of far-end audio at the default search
  window. An agent that speaks first can still interrupt itself once, at the start of the call.

- **The delay estimator now reports what it concluded**, on the `siphon_rtp::media` target and in
  three new counters: `siphon_rtp_aec_delay_locks_total`, `siphon_rtp_aec_delay_weak_locks_total` and
  `siphon_rtp_aec_delay_never_locked_total`. Each leg logs the delay it located and the window it was
  found in at `debug`; at `warn` it reports a lock whose correlation peak is too flat to be an echo
  (what a too-short window looks like from inside a canceller that is otherwise running perfectly), a
  delay sitting in the last eighth of its window (a real echo, but one more hop on that route puts it
  outside), and an estimator that consumed ~10 s of audio without committing anything — distinguishing
  a far end that never played from one whose audio was never usable.

  The peak's prominence over the correlation surface is the number that separates a *located* echo
  from a *picked* one; measured on the synthetic relay path, a located echo scores 100 against 4 for
  the same echo missed by a too-short window. The alerting signal is
  `weak_locks_total / locks_total`. These are process-wide rather than per-leg because a canceller is
  owned by a single per-call actor and is not reachable from a scrape; the per-leg numbers go out on
  the log line, where the call identity is already in scope. Draining the report is edge-triggered
  and stays inside the zero-per-frame-allocation gate.

- **The delay estimator now narrows onto the echo once it has found it**, so lags the echo
  demonstrably does not occupy stop competing for the pick. After a lock whose prominence clears the
  weak-lock threshold the peak search is restricted to `committed ± search_range/8`; a **weak** lock
  never narrows, because a weak lock is the signature of an echo *outside* the window and fencing the
  scan around it would make that mistake permanent. Six consecutive in-margin blocks that fail the
  confidence threshold widen it back — without that the narrowing would be a trap, and a path that
  genuinely moved (a re-INVITE onto another carrier route) would be invisible forever. Counted as
  `siphon_rtp_aec_delay_rewidens_total`.

  The margin is a **fraction** of the search range rather than a sample count: the estimator is never
  told its sample rate, so a fixed sample margin would be two different durations at 8 and 16 kHz —
  the exact trap that produced the original defect. Only the scan narrows; the accumulator keeps
  integrating every lag, so widening back costs nothing and the zero-allocation gate is untouched.

  This replaces the originally requested "centre the search on the measured round-trip time", which
  is not buildable where the defect lives. A WebSocket takeover leg carries **no RTCP at all**, so it
  has no RTT and no path to one; on the transcode path RTT needs both legs plaintext and arrives
  5–15 s into a call, while the estimator's first lock lands at ~1.5 s — after the decision it would
  have improved. Wiring it would have shipped a knob that silently does nothing on the one leg that
  reported the fault.

### Added

- **A long-tail echo-cancellation posture** (`echo_long_tail`), for a leg on a route the estimator
  cannot be trusted on. It spans the echo path with the adaptive filter itself and makes no alignment
  decision, so there is nothing to get wrong. On the fixture the difference is not marginal: against
  a 300 ms echo, a canceller given a 128 ms search window reaches **−0.8 dB** ERLE — slightly worse
  than leaving the audio alone — where a 512 ms tail on identical input reaches **43.6 dB**.

  Opt-in, because the cost is real: the MDF runs its gradient constraint's transform pair *inside* the
  per-partition loop, so an adapting block is `2K + 3` transforms. Measured per 20 ms frame at
  64/256/512 ms of tail — 17.6/55.7/106.7 µs at 8 kHz and 38.4/121.9/236.4 µs at 16 kHz — a 512 ms
  wideband tail is ~6× the filter cost the estimating build pays, plus ~96 KiB per leg. With it set,
  `echo_delay_search_ms` names the **tail** (16–512 ms). Such a leg has no estimator and so emits none
  of the lock reporting above; the build line names the posture instead.

  The tap cap rises 4096 → 8192 for the same reason the search cap did, and the partition ceiling
  becomes a refusal rather than a silent clamp — a cap that quietly returns a shorter filter than was
  asked for is the same defect as a search that quietly locks on noise. A compile-time assertion ties
  the two caps together.

- **`echo_residual_suppression`** wires the residual-echo WOLA post-filter, which had existed in the
  DSP crate with a bench and a zero-allocation test and **no production route at all**. Opt-in because
  it costs latency rather than cycles — one analysis window (~32 ms) on top of the block delay, free on
  a transcoded call and material on a turn-taking bridge. An unsupported rate drops the post-filter and
  keeps the linear canceller: losing an improvement to echo control is a quality regression, losing
  echo control is the bug.

### Fixed

- **The echo verdict's abstain floor was a whole-frame energy, so it meant two different amplitudes at
  the two wire rates** — and was loosest at 16 kHz, the rate the voice-AI guidance recommends. The
  looseness was one-directional: above the floor, a frame too quiet to judge yields a noisy removal
  ratio that can read as the agent's own audio and veto the **caller's** turn, the one direction this
  verdict must never fail in. Now a per-sample mean square, as `ws_vad_threshold` already is.

- **Relayed RTCP now carries the SSRC the receiving party actually gets media from.** The transcode
  path re-originates RTP under its own egress SSRC while forwarding the far party's reports untouched,
  so media and the reports about it arrived under two different source identities. RFC 3550 §6.4.1
  defines LSR per source SSRC, so a conforming receiver files the relayed SR under a source it gets no
  RTP from and reports `LSR = 0` for the stream it does get — leaving the engine's passive round-trip
  estimate uncomputable against a standards-compliant endpoint, and a passive monitor unable to
  correlate the leg. The existing test masked it by writing the peer's reply with the engine's egress
  SSRC *and* the far party's LSR together, a pairing only a non-conforming endpoint produces.

  This is the opposite of the in-kernel relay posture, where SSRC is preserved end to end and must
  stay so — not an inconsistency: that path forwards verbatim, so both already agree. Report *blocks*
  are deliberately left alone (translating them needs the peer direction's ingress SSRC, which a
  single direction does not hold); that remains a gap for the far end's own statistics.

### Performance

- The turn-edge veto's cost on a cancelling bridge tick falls from **0.59 µs to 0.14 µs**: its two
  per-frame energy sums move from `f64` to exact `i64`, and the second one now runs only for a frame
  loud enough to judge instead of unconditionally. `ws_bridge_tick_8k_20ms/aec_on` 5.03 → 4.58 µs
  against 4.44 µs with the verdict removed entirely.


## [0.4.6] — 2026-09-05

Two defects on the WebSocket-takeover downlink, both silent in every place an operator would look: the
control plane reports the bridge started, the leg counters show healthy `packets_out`, and a capture
shows well-formed RTP going to the right address.

**A patch.** `siphon-rtp-proto` is untouched — no verb, event, field or type changed — so a controller
floating on `^0.4` needs no work to take this, and the internal path-deps pinned at `"0.4.0"` still
caret-match.

**One behaviour change to be aware of.** A takeover leg now emits continuously — a low-level comfort
floor between turns — where it previously emitted only while the WS server was speaking. That is the
point (see below), but it does mean a takeover call's egress packet rate is now the ptime rate rather
than the bot's duty cycle. No other pipeline changes, and nothing about what the engine accepts,
decrypts or forwards moves.

### Fixed

- **The downlink no longer assumes one WebSocket frame is one ptime.** The bridge advanced the egress
  RTP timestamp by one ptime per frame *received* rather than by the samples that frame carried. The
  `start` envelope announces a ptime and the protocol asks for one frame per ptime, but nothing
  enforces it — and a server writing 40 ms per turn against a 20 ms ptime is an ordinary default, not
  a broken client. Each such frame was emitted as one oversized packet claiming to begin one ptime
  after the last, so timestamps advanced at half the rate of the audio, every packet overlapped its
  predecessor, and the handset played nothing.

  The same assumption cost audio a second way: a queue of whole frames popped once per tick drained at
  half the rate a 40 ms server filled it, so it saturated at the cap and drop-oldest discarded audio
  on top of the incoherence.

  The core now holds its playout as a **sample ring** and drains exactly one ptime per tick. The RTP
  cadence is the engine's own whatever the server's framing is, and the fixed per-ptime timestamp
  advance is correct by construction rather than by assumption. Frames *shorter* than a ptime are
  handled too, which a repacketizer at the encoder would not have covered.

- **A takeover leg keeps its egress clock running while the server is quiet.** It previously emitted
  nothing at all between turns, which is most of a conversation. A takeover leg is the caller's only
  far side — no second party, no relay behind it — so nothing else holds the return path open: the
  leg read as dead air and its NAT pinhole toward the caller expired between turns. An underrun now
  renders a low-level comfort floor, audio-encoded on the leg's own codec at the same level the
  transcode pipeline's comfort-idle egress uses (the constant moved to `siphon-rtp-codec` so the two
  cannot drift).

  Deliberately **not** RFC 3389 CN: a takeover answer negotiates no CN payload type, and inventing one
  at render time would put a format on the wire the caller never agreed to. Barge-in still flushes the
  queued bot audio — that is its whole point — but no longer stops the clock along with it.

  Net **faster** despite the extra copy, because the per-frame allocation the decode used to make is
  gone: the duplex tick with an engaged 16 kHz wire conversion drops from 8.74 µs to 7.75 µs, and the
  un-converted tick from 330 ns to 263 ns. Zero per-tick heap — the ring, the staging frame and the
  decode scratch are all preallocated. See `docs/security-and-nat.md` Layer 5e.

## [0.4.5] — 2026-09-05

Three of the engine's userspace slow paths never told the idle sweep they were alive, so it reaped
calls that were plainly carrying audio. On a WebSocket takeover that capped **every** call at the
media timeout — 30 s by default — and the teardown is indistinguishable from the caller hanging up.

The mechanism is worth stating, because it is a rule the codebase deliberately holds and three paths
simply missed. The sweep reads `Datapath::last_activity`, and the `Redirect` arm never writes it: each
userspace consumer stamps for itself, *after* its own source gate, so a spoofed spray cannot hold a
dead path open. The media pipeline, the conference room and the text relay each do that from their
per-call actor. The WebSocket takeover, the SDES bridge and the DTLS bridge did not do it anywhere, so
their endpoints sat at the call's `created_tick` for its whole life.

**A patch.** `siphon-rtp-proto` is untouched — no verb, event, field or type changed — so a controller
floating on `^0.4` needs no work to take this, and the internal path-deps pinned at `"0.4.0"` still
caret-match. Nothing about what the engine accepts, decrypts or forwards changes; the only behaviour
delta is which calls the sweep considers idle, and it now considers idle exactly the ones that are.

### Fixed

- **A WebSocket-takeover call is no longer reaped at the media timeout while its caller is talking.**
  `WsRegistry::dispatch` stamps the endpoint's liveness on each packet that clears the source gate
  and, on a secure leg, SRTP authentication — and before the bridge's mailbox, so a bridge that is
  momentarily behind is not mistaken for a dead call. A takeover leg is the one userspace `Redirect`
  consumer with no per-call actor to stamp from (its bridge task lives in `siphon-rtp-media`, where no
  datapath is in scope), so the registry carries the datapath itself behind a narrow object-safe
  `MediaActivity` handle on the route.

- **An SDES-SRTP or DTLS-SRTP bridged call is no longer reaped while media crosses it.** The same gap,
  reached a different way: *both* legs of a bridged call are `Redirect`, so there is no `Forward` rule
  stamping anywhere on the call. `SrtpBridge::handle` and `DtlsBridge::handle` now stamp after the
  gate and after the crypto, so a forged or replayed packet still cannot keep a dead call alive. The
  DTLS bridge's `Pipeline`-mode media needed no change — the per-call actor it is handed to already
  stamps.

  Liveness is claimed only for media the leg actually accepted. An off-source packet, a packet on an
  ICE leg whose agent has not selected a pair, and a forged packet on a secure leg each stamp nothing,
  and each is a test. Costs ~19 ns per accepted packet; the rejected-packet path is unchanged, so
  flooding a leg from an unsignalled address still costs less than sending it real media. See
  `docs/security-and-nat.md` §4 layer 6 and Layers 5 / 5e.

## [0.4.4] — 2026-09-05

0.4.2 gave the `received-from` hint the job of aiming the relay as well as gating it, and listed the
paths it reached. The WebSocket-takeover pipeline was not among them, and it is the one path where
getting this wrong costs everything rather than a window. On a relay leg a wrong destination is
bounded by the datapath's own symmetric-RTP latch, which corrects it on the peer's first accepted
packet — the ~400 ms 0.4.2 describes. A takeover leg has no reverse relay direction: no forward rule
faces it, so there is no datapath latch behind it and nothing ever corrected the address. A caller
behind NAT had every downlink packet addressed to the private `c=` for the whole call.

It presents as a bridge that is simply dead, which is why it is worth describing rather than just
listing. The signalling is clean, the SDP answer is clean, the bridge attaches and reports itself
started, the caller's audio arrives and decodes perfectly — and nothing comes back, with nothing on
the control plane saying why.

**A patch.** `siphon-rtp-proto` is untouched — no verb, event, field or type changed — so a
controller floating on `^0.4` needs no work to take this, and the internal path-deps pinned at
`"0.4.0"` still caret-match. Behaviour changes only on `PipelineKind::Ws` legs: where their downlink
is aimed before their peer has been heard from, and that it now follows that peer. No other pipeline
is touched, and no SDP presented to any party changes.

**One behaviour change to be aware of.** A takeover leg carrying the `symmetric` flag now follows the
first source that reaches it, exactly as a `symmetric` relay leg always has. That width is what the
flag asks for, but it is still the wrong tool for a NATed takeover: the `received-from` hint reaches
the same destination while leaving the ingress gate `Exact`, and `symmetric` widens that gate to
`Any`. If it was set on a takeover leg purely as an attempt to work around the defect below, remove
it and supply the hint instead.

### Fixed

- **A WebSocket-takeover leg aims its downlink at the `received-from` address, not the signalled
  one.** The hint reached that leg's ingress gate and stopped there, so a UA whose `c=` advertised an
  unusable private address had the bridge's downlink sent to that address. The same
  `(hint IP, signalled port)` pair the gate already computes is now the destination at every takeover
  setup site: the two-leg `offer`, the single-leg `answer_local`, a `ws_uri` arriving first at
  `answer`, and the runtime attach's fallback for when the relay it displaced had not latched
  anything yet.

- **A WebSocket-takeover leg latches its egress to the source its media arrives from.** Every other
  pipeline gets this from the datapath; this one had nothing, so a destination the signalling got
  wrong stayed wrong for the life of the call. `WsRegistry::dispatch` now applies the same
  SSRC-consistent symmetric-RTP latch (RFC 3550 §8) the relay and transcode paths use — literally the
  same `SymmetricLatch`, so the two userspace `Redirect` paths cannot drift on what counts as a
  genuine NAT rebind and what counts as a hijack spray. It matters beyond the seeded address: behind
  a symmetric NAT the public media port need not be the signalled one, so the hint fixes the address
  and the latch fixes the port.

  The posture is the one the relay paths already hold. The latch is offered a packet only after the
  source gate and, on a secure leg, only after SRTP authentication, so a packet that fails RFC 3711
  §3.3 can never re-point a call's audio; only RTP media is offered, so a STUN or DTLS record on a
  muxed takeover port cannot steer the downlink; a new source keeping the stream's SSRC follows a
  rebind, and one carrying a different SSRC never moves it. On an ICE leg the latch is off entirely —
  the agent's selection is the only thing that may adopt a transport (RFC 8445 §7.3.1.3), the same
  posture the datapath takes with `LatchPolicy::Off` on an ICE relay leg. Costs ~17 ns per packet and
  allocates nothing, both gated. See `docs/security-and-nat.md` §4 layers 2–3 and §5e.

## [0.4.3] — 2026-09-04

The engine marked nothing. Every media datagram it emitted left at DSCP 0 — best effort — on the
userspace relay and on the AF_XDP TX path, while the in-kernel `XDP_TX` path passed through whatever
byte the sending UA set, so the same call could be marked differently depending on which datapath
carried it. A media relay's entire job is the real-time plane; leaving it in the default class is
wrong on a link that is ever congested, and it is a one-line configuration on every other engine in
the room (`tos_audio` in Asterisk, `tos` in rtpengine).

**A patch.** `siphon-rtp-proto` is untouched — no verb, event, field or type changed — so a
controller floating on `^0.4` needs no work to take this, and the internal path-deps pinned at
`"0.4.0"` still caret-match. The kernel flow-map ABI is also unchanged: the marking is node policy,
so it is a load-time `.rodata` constant rather than a per-flow field.

**One behaviour change to be aware of.** Media now leaves marked EF where it previously left
unmarked. On a network that classifies on DSCP this is the point; on a network with a policer that
drops or reclassifies unexpected EF at its edge, set `--media-dscp BE` (or the code point that
network expects) to restore the old behaviour exactly — `BE` does not write a zero, it leaves the
byte alone.

### Added

- **DSCP marking on outbound media, defaulting to EF.** `--media-dscp` (config file: `media_dscp`)
  takes a DiffServ name — `EF`, `CS3`, `AF41`, `VA`/`VOICE-ADMIT`, `BE`, the `CS`/`AF` pool-1 set —
  or a raw `0`–`63`, the same vocabulary siphon-sip uses for signalling. The default is **EF** (46,
  RFC 3246; RFC 4594 §4.1 assigns EF the Telephony service class), which is TOS byte `184`: the
  value operators already configure as Asterisk's `tos_audio` and rtpengine's `tos`, so a node
  migrating from either needs no equivalent line.

  All three egress paths mark identically, so a call's marking never depends on which datapath
  carried it: the userspace relay sets `IP_TOS`/`IPV6_TCLASS` on each bound media socket (a
  dual-stack `::` socket gets both, since a v4-mapped destination egresses through the IPv4 path);
  the AF_XDP TX frame builder writes the byte before computing the header checksum; the in-kernel
  `XDP_TX` fast path rewrites it alongside the address/port rewrite with an RFC 1624 incremental
  checksum fixup, proven against a full RFC 1071 recompute — including the composition of the two
  fixups — by proptest.

  `BE` (or `0`) means *do not mark*, not *mark zero*: the socket option is never set and the kernel
  path skips the write, so an operator marking upstream (tc, a CNI plugin, a hypervisor) is not
  overwritten. Marking is socket-level, not per-packet, so RTP, RTCP, STUN and DTLS on a muxed
  socket all carry it. Only media is marked — the control listeners, the metrics/health server, the
  HEP exporter and the WS bridge stay at best effort. A failed `setsockopt` warns and carries on: a
  sandbox that forbids the option must not take a call down. See
  [`docs/datapath.md`](docs/datapath.md#qos-marking-dscp).

## [0.4.2] — 2026-09-03

Cut for the same reason as 0.4.1: the defect below is silent on the control plane. The `answer`
succeeds, the call is up, the gate is correct — and the audio of whichever party speaks first goes to
an address that cannot be reached, for as long as it takes the other side to send its first packet.
Nothing in the engine's own logs says so; it shows up in a capture on the node as RFC 1918 datagrams
leaving it.

**A patch.** `siphon-rtp-proto` is untouched — no verb, event, field or type changed — so a
controller floating on `^0.4` needs no work to take this, and the internal path-deps pinned at
`"0.4.0"` still caret-match. Behaviour changes only for a call whose peer supplied a `received-from`
hint, and only in where the relay aims before that peer's first packet latches; the gate, the latch
and the SDP presented to either party are unchanged.

### Fixed

- **`received-from` now aims the relay as well as gating it.** The hint re-keyed each leg's ingress
  gate to the peer's real post-NAT source, which is what it is for, but the forward *destination* was
  left on the address the peer signalled. For a NATed UA that is an RFC 1918 address it never receives
  on, so until that peer's own first packet moved the latch, the other party's media was addressed
  into the void — the whole pre-latch window, around 400 ms at 20 ms ptime on a call where the callee
  speaks first, and RFC 1918 datagrams leaving the node.

  The same `(hint IP, signalled port)` pair the gate keys on is now the destination each direction
  starts from, everywhere an initial destination is derived from a signalled address: the in-kernel
  relay (RTP and companion RTCP), the SDES and DTLS bridges, all three transcoding pipelines, and the
  RFC 4103 text relay in both its plaintext and secure forms.

  It is an opening guess and stays confined to the pre-latch window: behind a symmetric NAT the public
  media port need not be the signalled one, so the latch still governs from the first accepted packet
  onward and none of this widens what the engine will accept. The gate policy, the latch and the SDP
  presented to either party are unchanged. See `docs/security-and-nat.md` §4 layer 2.

- **A DTLS-SRTP far leg no longer gates its plaintext near leg on the address that leg signalled.**
  Both DTLS plans built their near-side source filter straight from the signalled `c=`, skipping the
  `received-from` tightening every other pipeline applies, so a NATed plaintext leg bridged to a
  WebRTC peer had its media dropped outright rather than merely misaimed. Found while fixing the
  above; the two now share one effective address.


## [0.4.1] — 2026-09-03

Cut immediately, because the defect below does not present as a refused command: the call answers,
the media plane installs no forward rule, and both directions carry nothing until the media-timeout
sweep reaps it. A controller that does not treat a failed `answer` as fatal keeps the dialog — and
its charging — running over silence.

**A patch, not a minor.** `siphon-rtp-proto` is untouched: no verb, event, field or type changed, so
a controller floating on `^0.4` compiles against exactly what it did before and needs no work to
take this. What does change is runtime behaviour, deliberately — a call whose answerer selected a
codec other than the offerer's first choice now relays where it used to transcode. The only
configuration that depended on the old behaviour is `codec-mask-X` / `codec-consume-X` (and a
`codec-offer` whitelist), which ask for that transcode explicitly and still get it.

### Fixed

- **A call is no longer transcoded just because the answerer picked something other than the
  offerer's first codec.** Leg A's codec was captured at `offer` as the first payload type on its
  `m=` line and never revisited, so an offer of `G729 PCMA 101` answered with `PCMA` was resolved as
  a G.729-to-G.711 transcode. RFC 3264 §6.1 makes the answerer's choice the format for the stream,
  and the engine relays that answer to A unchanged on every non-transcoding pipeline, so A sends
  PCMA too: the call was a plain relay all along.

  The visible failure was a call that answered and then carried nothing. `build_direction` asked for
  a G.729 decoder, got `CodecError::Unsupported`, and the `answer` verb failed while the dialog
  stayed up — silent audio for the length of the call. G.729-first offers are common on mobile
  clients configured for bandwidth, and the operator does not control which codec the far carrier
  picks. Any offer whose answerer chose a lower preference was affected; it was only fatal when the
  first-listed codec had no implementation, and merely wasteful otherwise (a `G722 PCMU` offer
  answered as `PCMU` transcoded a call that both ends were happy to relay).

  The engine now adopts the codec the answer selected whenever it is one A offered, and transcodes
  only where the two sides genuinely diverge: B chose a codec `codec-transcode-X` put in the far
  offer that A never sent, or the profile withheld A's own codec from B (`codec-mask-X` /
  `codec-consume-X` / a `codec-offer` whitelist), which is those flags asking for exactly that
  transcode and still behaves as before. A re-offer is judged the same way — it is refused only when
  it *drops* the negotiated codec, not when it restates the preference order it opened with, which
  is what a re-INVITE from such a phone does on every hold and resume.

- **An unsupported-codec failure names the codec.** `media pipeline (A→B): unsupported: unknown or
  unsupported codec` identified neither the codec, the payload type, nor whether the decode or the
  encode side was refused, while the engine knew all three. It now reads
  `cannot decode the ingress codec G729/8000 (payload type 18)`, and the codecs that are planned but
  not built — G.729, G.723.1, EVS — say so by name and repeat that passthrough is unaffected, the
  way the AMR message already did.


## [0.4.0] — 2026-09-01

Cut so controllers can build against the takeover-bridge lifecycle: `siphon-rtp-proto` **0.4.0**
carries `attach_ws_bridge` / `detach_ws_bridge` and the `ws_bridge_started` / `ws_bridge_ended`
events that [SIPhon](https://github.com/siphon-project/siphon) compiles against.

**A minor, not a 0.3.x patch**, because a controller floating on `^0.3` would otherwise pick this up
from an ordinary dependency bump. The JSON wire stays backward compatible as always — new verbs a
peer never sends, and new event tags an older consumer decodes as `Event::Unknown` — and `Command` /
`Event` have been `#[non_exhaustive]` since 0.3.0, so a downstream `match` keeps compiling. What the
minor buys is that picking the change up is a *decision*: the engine's runtime behaviour changes (a
takeover bridge now has a lifecycle, and `block_media` is refused on a call that has one), and that
should not arrive in a consumer's build unannounced.

### Added

- **The WebSocket takeover bridge has a lifecycle.** `ProfileFlags::ws_uri` could only ever create a
  bridge at negotiation and destroy it with the call, so a controller could not attach one to a call
  already up, move one to a different server, or take one off without tearing the call down. Two
  verbs close that:

  - **`attach_ws_bridge`** (`call_id`, `from_tag`, `ws_uri`), following `attach_ws_tee`'s
    replace-on-existing shape, so one verb covers both halves:
    - On a call that **already has** a bridge it **re-points** it — the headline case, moving a live
      call's audio to a different consumer. The leg does not renegotiate: its codec, wire rate,
      uplink VAD / noise suppression / echo cancellation, source gate, SRTP keying and ICE-selected
      egress are all carried across rather than rebuilt, so there is no re-INVITE and nothing
      silently reverts to a default. The outgoing connection is closed and awaited before the
      replacement is registered, so two drain tasks never write to the leg at once.
    - On a call that has **none** it **takes a live two-party relay over**: A's media goes to the WS
      server and the A↔B path is unwired, so leg B hears nothing until the bridge is detached.
  - **`detach_ws_bridge`** (`call_id`, `from_tag`) reinstalls the exact forward rules the takeover
    displaced — gate and latch policy included — and the two parties hear each other again.
    Idempotent on a call with no bridge.

  Both are native JSON verbs; the NG/bencode front-end does not carry them.

- **`ws_bridge_started` / `ws_bridge_ended` events.** A takeover bridge dying used to be **silent**:
  the tee had `ws_tee_ended`, the bridge had nothing at all — and a takeover bridge is leg A's *only*
  far side, so its death is one-way audio on a live call with no signal anywhere. `ws_bridge_ended`
  is emitted exactly once per started bridge with a `WsBridgeEndReason` mirroring the tee's:
  `detached` (a detach, or the close half of a re-point — the only orderly end), `server_closed`,
  `server_stopped`, `call_ended`, `transport_error`. Anything but `detached` is also logged at WARN,
  so a node with no event consumer still leaves a trace. `ws_bridge_started` reports the negotiated
  wire rate and the `stream_id` matching the WS `start` frame, for bridges stood up at negotiation as
  well as at runtime.

- **`siphon_rtp_ws_bridges` gauge** — live takeover bridges, alongside the existing tee gauges (which
  the metrics reference had never listed; it does now).

### Fixed

- **A stream's `*_started` event is now guaranteed to precede its own `*_ended`.** Both the takeover
  bridge and the WebSocket tee spawned their transport task *before* enqueuing the start event, so a
  media server that closes on the handshake could have its end event enqueued first — leaving a
  consumer with an `ws_bridge_ended` / `ws_tee_ended` for a `stream_id` it was never told had
  started. Anything keying per-stream state on the start (the obvious way to consume these) would
  fault or leak on the unknown stream. Both now enqueue the start before the task that can report an
  end exists; the event channel is FIFO and the spawn happens strictly afterwards, so the ordering is
  structural rather than a matter of timing. The contract documents the guarantee on both end events.

  Each half has its own guard, asserting the *sequence* (start first, then an end naming the same
  `stream_id`) rather than that an end arrives eventually — a guard that drains until it finds the
  event it wants cannot see this defect at all, which is how the tee carried it undetected from the
  day it shipped. Both were mutation-checked by reverting only their own reorder and re-running the
  full engine suite: the bridge's guard caught it in 2 of 15 runs, the tee's in 3 of 15. The tee
  needs 512 attach/detach rounds to get there because its window is a single map insert, against a
  watch, a second task spawn and two inserts on the bridge.

  The tee half is a pre-existing defect, not new in this release — the bridge inherited the shape
  from it.

### Changed

- **`block_media` / `unblock_media` are refused on a WebSocket-takeover call.** They already made no
  sense there — a takeover call's wire bytes are not the two-party media, which is why recording,
  SIPREC, the tee and `block_dtmf` all refuse it — and once a bridge can be *attached* to a live
  relay it became unsafe: such a call still holds the displaced relay's forward rules so its detach
  can reinstall them, and `unblock` walks exactly that list, which would have pulled leg A back off
  the bridge with nothing reporting it.

- **An ICE selection on a takeover leg is recorded with `send_replace` rather than `send`.** A
  `watch::Sender::send` fails and leaves the value untouched once every receiver is gone, which is
  what happens the moment a bridge's drain task exits. The watch now outlives that task (a re-point
  reuses it), so a selection landing on a leg whose bridge has died must still be recorded, or the
  replacement bridge would start out aimed at the pre-ICE address.

### Dependencies

- `chacha20` 0.10.1 → 0.10.2 in all three lockfiles (workspace, `fuzz/`, `crates/siphon-rtp-xdp/`).
  0.10.1 was yanked; it reaches the tree transitively through `tokio-tungstenite`'s `rand`, and none
  of it is in `siphon-rtp-proto`'s graph.

### Not included, and why

**Detaching a bridge that was negotiated with `ws_uri` is refused** (`ws-bridge-negotiated`), not
performed. That bridge *is* the call's media path: nothing was displaced, a two-leg negotiated
takeover never wired A↔B (leg B's ports exist, but its codec was never negotiated against A's), and a
single-leg `answer_local` takeover has no second party at all. Detaching it would have to *invent* a
media path from state the engine does not hold — and answering `ok` on a call that now has no audio
path is worse than the gap this work package set out to close. The controller keeps both working
options, named in the refusal: re-point the bridge, or `delete` the call. Handing a negotiated
takeover to a real leg B remains the distinct, unimplemented transition it was.

## [0.3.1] — 2026-08-31

A small release, cut so controllers can pick up the control-contract additions:
`siphon-rtp-proto` **0.3.1** carries the lawful-interception verbs and types that
[SIPhon](https://github.com/siphon-project/siphon) compiles against for the X1/X2 side.

### Added

- **Lawful interception — ETSI TS 103 221-2 X3 content delivery.** Intercepted media is framed and
  shipped to a Mediation Function **straight from the media plane**, over its own
  mutually-authenticated TLS connection, instead of being forked through the signalling process.
  Attach it to a live call with `attach_x3` (`delivery`, `xid`, `correlation_id`, `target_leg`) and
  stop it with `detach_x3`; both are additive, so the call keeps relaying, recording and teeing.
  Scope here is X3 content only — X1 provisioning and X2 IRI live in the signalling plane.

  - New crate **`siphon-rtp-li`**: the clause 5 wire format on its own, pure Rust and std only.
    Written against **V1.4.1 (2021-04)** with every constant carrying its clause citation, and
    validated three ways — byte-exact fixtures, a known-answer test against a PDU captured from an
    unrelated implementation, and an independent third-party Wireshark dissector driven through
    `tshark`. Framing costs ~49 ns/packet and allocates nothing per intercepted frame.
  - **Control contract** (`siphon-rtp-proto`): `Command::AttachX3` / `Command::DetachX3`, the `Xid`
    task-identifier type (UUID on the wire, carried opaquely), `X3TargetLeg`, and
    `Event::X3Started` / `Event::X3Loss` / `Event::X3Ended` with `X3EndReason`. Additive —
    `Command` and `Event` are already `#[non_exhaustive]`, so no consumer breaks.
  - **Configuration** (`x3_client_cert`, `x3_client_key`, `x3_ca`, `x3_network_function_id`,
    `x3_interception_point_id`, `x3_buffer_packets`, `x3_keepalive_secs`). All three PEM paths are
    required; a half-provisioned node counts as unprovisioned. **Without them `attach_x3` is
    refused**, never accepted and left inert — an interception that reports success and delivers
    nowhere reads as a served warrant.
  - Delivered content is what the engine **accepted**: after SRTP decryption and after the
    authentication and replay checks, so a secure leg yields plaintext RTP and a forged, replayed or
    not-yet-keyed packet yields nothing. Coverage includes the SDES and DTLS **crypto bridges**,
    which relay without decoding — without that, an ordinary same-codec WebRTC call would have been
    silently uninterceptable.
  - Loss is treated as reportable, not best-effort: the buffer survives a Mediation Function outage
    rather than discarding through it, a full buffer drops the *arriving* packet so what was
    delivered stays a contiguous prefix, and every drop is counted and raised as `Event::X3Loss`.

  See [docs/lawful-interception.md](docs/lawful-interception.md).

### Fixed

- **The WS uplink VAD's trailing hangover was counted in milliseconds, not ptime frames** — a 0.3.0
  regression from the detector-selection refactor, which moved the ms → frames conversion into
  `WsVadConfig` and then called it with a hard-coded 1 ms ptime. `ws_vad_hangover_ms: 300` built an
  energy gate holding speech for 300 *frames* (six seconds at a 20 ms ptime), and the 200 ms default
  held it for four, so `speech_stopped` — the turn endpoint a voice-AI server commits ASR on — never
  arrived inside a normal turn and the next `speech_started` could not fire either. `speech_started`
  and barge-in were unaffected, which is what made it look like turn-taking still worked. The
  detector is now built with the leg's own ptime. The pre-existing unit test only ever covered the
  conversion helper, which was the half that was right, so the guard is a new end-to-end one: it
  offers a leg with `ws_vad` and a 300 ms hangover, talks into it over real RTP, and counts the
  uplink frames a WS server sees between `speech_started` and `speech_stopped` — 15 frames at the
  leg's 20 ms ptime, against the 300 the defect produced.

### Internal

- **The memory-leak soaks now gate on a converged steady state rather than a fixed warmup.** The
  intermittent "overlay playback leaked ~600 KB" was measurement, not a leak: the delta does not
  scale with cycles, and the plateau's height and the cycles needed to reach it both scale with core
  count, so no fixed warmup could be right about it. The new gate churns until ten consecutive
  segments come back flat and then holds the last five to 16 bytes per cycle — 109× tighter than the
  bar it replaces, which passed an injected 64-bytes-per-cycle leak most of the time.
- **Release CI publishes `siphon-rtp-proto` to crates.io on a tag**, authenticated by Trusted
  Publishing rather than a stored token, and reachable by `workflow_dispatch` against an existing tag
  so a release predating the job can still be published.
- Third-party notices now credit the projects the X2/X3 framing was validated against — Wireshark,
  hyavari's `x2x3PduDissector`, and sipgate's MIT-licensed LI reference implementation and simulator,
  whose captured demo PDU established the PDU-format version. None of it is redistributed here.
- Docs: the echo canceller runs in the wire domain, not at the codec's native rate.

## [0.3.0] — 2026-08-21

### Breaking changes

**The JSON wire is backward compatible.** Every new field is `Option` (or a `bool` with
`skip_serializing_if`), the default `ProfileFlags` still serialises to `{}`, and an event tag a
consumer does not recognise still decodes to `Event::Unknown`. An existing controller's frames go
out byte-identical and are understood unchanged. The breaks are in the **Rust API** of
`siphon-rtp-proto` and in **runtime behaviour**.

Rust API:

- **The contract enums are now `#[non_exhaustive]`** — `Command`, `CmdResult`, `Event`,
  `PlayEndReason`, `PlayMediaSource`, `WsTeeEndReason` and `ProtoError`. A downstream `match` on any
  of them now needs a wildcard arm. That is a one-time cost that buys the opposite for every release
  after this one: adding a variant stops being a breaking change. `WsTeeDirection`, `WsVadEngine`,
  `ConferenceRole` and `BridgeDirection` are deliberately left exhaustive — those select engine
  behaviour, and a consumer that swept a new value into a wildcard would silently do the wrong thing
  instead of failing to build. The reasoning is recorded per type in the crate docs.
- **New variants**: `Command::SetPlayGain`, `Event::BeepDetected`, `PlayMediaSource::Tone` and
  `PlayMediaSource::Http`; plus a new `WsVadEngine` enum.
- **New fields on existing struct variants**: `overlay` and `gain_decibels` on `Command::PlayMedia`,
  `play_id` on `Command::StopMedia`, `sample_rate` on `Command::AttachWsTee`, and `beep_detection`,
  `beep_cadence_guard_ms`, `ws_sample_rate`, `ws_vad_engine`, `ws_vad_min_speech_ms` and
  `ws_tee_sample_rate` on `ProfileFlags`. Rust code that constructs these exhaustively (without
  `..Default::default()`) must be updated. Note the limit of what the previous bullet buys:
  `#[non_exhaustive]` at the **enum** level does not make *adding a field to a struct variant*
  additive. Only per-variant `#[non_exhaustive]` would, and that also stops other crates
  constructing the variant at all, so it is deliberately not applied — adding a field to a struct
  variant stays a breaking change.

Behaviour:

- **`play_media`'s `duration_ms` is now enforced.** It was parsed and dropped, so a caller that set
  it heard the whole prompt anyway; it now caps playout exactly as the contract always described. A
  controller that was relying on the field being ignored will see truncated playback.
- **`ws_uri` on a secure or ICE offerer is refused at offer time**, with a stable leading reason
  token, where it used to return `ok` and produce a call that answered and bridged nowhere. A
  controller that read the old `ok` as success now gets an error instead of a silently dead call.
- **`play_media` on a call with no media actor now errors** instead of returning a `play_id` and a
  `play_finished` that never arrived.
- **Media from an unvalidated source on a redirected ICE endpoint is now dropped** (the security fix
  below). Traffic that was reaching a conference seat, a promoted userspace call or a WebSocket
  takeover leg from a transport ICE never validated stops being relayed. That is the point of the
  fix, but it is a behaviour change for anything that was unknowingly relying on the open gate.

### Added

- **Overlay playback.** `play_media` with `"overlay": true` mixes audio *under* a leg's live egress
  instead of replacing it: ringback beneath a leg that has not answered, hold music beneath silence,
  a background bed beneath a conversation. Up to **four concurrent overlays per direction**, each
  addressed by its own `play_id` for `stop_media` and `set_play_gain` and each ending with its own
  `play_finished`; a fifth is rejected with an error naming the cap rather than displacing one. An
  overlay rides the live stream when there is one (one overlay frame per emitted egress frame, so it
  adds no packets) and carries the egress itself when there is not — which is what makes ringback
  toward a leg receiving no media work. Mixing accumulates in `i32` and saturates, like the
  conference mix bus. Zero per-tick heap allocation, proven by a counting-allocator test.
- **Playout gain** — `gain_decibels` on `play_media` (overlay *and* superseding), in whole decibels
  over −60 … +12 dB, plus a new `set_play_gain` verb to retune a playback that is already running.
  Better than 0.1 dB accurate across the range; saturating, so a boost clips rather than wraps.
- **Tone generation** — a new `{"source": "tone", "tone": "…"}` playback source. Fourteen cited
  call-progress presets (`ringback_eu`, `busy_na`, `dial_uk`, …) from ETSI ETR 187, Telcordia
  GR-506-CORE and the ITU-T E.180 Supplement 2 national tables, at the −10 dBm0 nominal of ITU-T
  E.180/Q.35 §2 — plus a documented cadence grammar (`425/1000,0/4000*inf`) for anything the table
  does not cover, parsed with typed errors and fuzzed (`tone_spec_fuzz`). Tones render directly at
  the leg's codec rate off a 32-bit phase accumulator, so they are never resampled and allocate
  nothing per frame.
- **Playback from a URL** — a new `{"source": "http", "url": "…"}` source fetched by the engine over
  `http`/`https`. Bounded on every axis (connect, first-byte and overall timeouts, a body-size cap
  enforced against `Content-Length` *and* while reading, a redirect cap), all configurable via
  `--media-fetch-*` / the TOML equivalents. The fetch runs on its own task, so it never touches the
  media path or stalls the control connection: the accept returns a `play_id` immediately and any
  failure resolves the playback with `play_finished` reason `error`. Only `http`/`https` are
  accepted and every redirect hop is re-validated, with an optional `--media-fetch-allow-host`
  allow-list; the SSRF posture is documented in `docs/control/json.md`.
- **`stop_media` can target one playback** — an optional `play_id` stops just that one and leaves the
  rest running. Without it the verb still stops everything on the call, exactly as before.
- **Answering-machine (voicemail beep) detection** — opt-in per call via the new `beep_detection`
  profile flag, reporting the new `beep_detected` event (`call_id`, `from_tag`, `to_tag?`,
  `frequency_hz`, `duration_ms`, `offset_ms`) so a controller can abort an attended transfer instead
  of bridging a caller into a voicemail box. A new pure-Rust `RecordToneDetector`
  (`siphon-rtp-dsp`'s `tone_detect`) runs on the leg's decoded ingress over the same √Hann WOLA STFT
  the noise suppressor uses, and requires a tone to pass *every* discriminator: narrow-band energy
  concentration, no second tone (which is what excludes DTMF, ITU-T Q.24), frequency stability,
  amplitude stability, a 120–1000 ms duration, and — the discriminator that separates a record tone
  from ringback / busy / congestion / the special-information tone — no repeat inside a configurable
  cadence guard (`beep_cadence_guard_ms`, default 4500 ms, which is also the reporting latency).
  Setting the flag promotes a same-codec call from the in-kernel relay to the userspace media
  pipeline exactly as `noise_suppression` does; supported at 8 and 16 kHz, inert elsewhere. Fires
  once per leg per call. Validated against a synthesised corpus (196 must-fire / 240 must-not-fire
  cases across both rates, 0 false negatives and 0 false positives), benched at ≈ 2.1 µs/frame at
  8 kHz and ≈ 4.0 µs at 16 kHz (about a third of the noise suppressor's cost measured on the same
  run) with zero per-frame heap allocation. See
  [docs/control/json.md](docs/control/json.md#answering-machine-beep-detection) for the parameters,
  the operating point and what it cannot do.
- **Neural voice-activity detection** (`siphon-rtp-dsp`) — the Silero VAD v5 network as a
  hand-written pure-Rust forward pass with its 309 633 parameters embedded in the binary (~1.2 MB,
  MIT, provenance and hashes in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)). No inference
  runtime, no shared library, no extra deployment artifact: siphon-rtp stays one static binary. The
  existing `EnergyVad` is unchanged and stays the default.

  The energy detector answers "is something loud here", so as a *turn* detector it fires on mains
  hum, breathing and fan noise. On synthetic hum and breathing at four times the default energy
  threshold — where the energy gate fires throughout — the network peaks at probability 0.07 and
  0.35. Validated against the published ONNX graph run by `onnxruntime` out of tree: worst
  per-window probability error 1.3e-6 and **100 % decision agreement over 937 windows** (30 s) of
  speech, plus committed hum / breathing / echo / speech-onset cases
  (`crates/siphon-rtp-dsp/tests/vectors/`, regenerated by `reference/silero-vad/`).

  Framing is the model's own 512 samples at 16 kHz (32 ms) run on its own cadence fed from the media
  frame clock, which puts the turn-detection floor at 32 ms plus up to one media frame; a leg at any
  other rate is resampled into the detector. Cost: ~37 µs per 32 ms window; on the WS bridge tick,
  ~27 µs per 20 ms frame on an 8 kHz leg (resample included) against ~83 ns for the energy gate,
  about 0.14 % of one core per call. Zero heap allocation per window and per bridge tick.
- **`ws_vad_engine`** profile flag — `energy` (default, unchanged behaviour) or `neural`, selecting
  the WS voice-AI bridge's uplink detector. A selection the engine cannot build for the leg fails
  the offer with a reason rather than downgrading to the detector the controller was avoiding.
- **`ws_vad_min_speech_ms`** profile flag — a **leading** minimum-speech run: the uplink must read
  as speech continuously for that long before `speech_started` (and barge-in) fires. Previously the
  edge fired on the first speech frame, so a cough, a door or one burst of echo interrupted the
  prompt. Unset ⇒ unchanged behaviour. Works with either detector.
- **Selectable WebSocket wire sample rate.** The L16 rate a WS consumer exchanges is now negotiable
  and independent of the leg's codec rate, on both WS shapes:
  - `sample_rate` on `attach_ws_tee` and `ws_tee_sample_rate` in `ProfileFlags` — every tapped leg is
    resampled into the requested rate before framing, so an 8 kHz G.711 call can be teed at 16 kHz
    and a stereo tee over two different codecs produces one coherent stream. The `start` envelope's
    `media.sampleRate` and the `ws_tee_started` event both report the **negotiated** rate.
  - `ws_sample_rate` in `ProfileFlags` for the `ws_uri` takeover bridge, applied in **both**
    directions (leg → wire on the uplink, wire → leg on the downlink before re-encoding).
  - All three are strictly additive and optional; unset means exactly the previous behaviour (follow
    the leg codec's PCM rate, with no conversion built at all). An unserviceable rate — zero, outside
    8000–48000, or not a multiple of 1000 — is rejected with a typed error at attach/offer/answer
    time, before anything is dialled, promoted or attached, and is never silently clamped.
- **WebSocket takeover on a secure offerer.** A takeover call (`ws_uri`) makes the WS media server
  leg A's far side, which makes the engine A's cryptographic peer when A negotiated SRTP.
  `answer_local` now terminates that: it mints the engine's **own** SDES key (RFC 4568) or advertises
  its own certificate fingerprint plus the complement `a=setup` role (RFC 5763 §5), then decrypts A's
  ingress before the decoder and encrypts the bridge's downlink before it leaves (RFC 3711). DTLS-SRTP
  (RFC 5764) reuses the existing bridge through a new `PipelineTarget::Ws`, so the RFC 7983 demux and
  the handshake stay where they are and the takeover leg is the single owner of the key.
- **Full ICE on a takeover leg.** A takeover leg's egress belongs to the bridge's drain task rather
  than a datapath forward rule, so an RFC 8445 selection is now routed to `WsRegistry::ice_selected`
  as well as to the datapath: it re-points the downlink at the selected pair (§8.1.1) and narrows the
  source gate to it. Nothing crosses the leg before the agent selects (§12).

### Changed

- **The published contract enums carry `#[non_exhaustive]`** so that adding a variant is additive
  from here on. See the Breaking changes call-out above for which types, which are deliberately
  exempt, and why.
- The WS bridge's uplink noise suppressor and echo canceller now run in the **wire** rate domain —
  the domain the far side hears, and the only one that keeps the canceller's near-end input and
  far-end reference in a single rate and frame length. A wire rate the noise suppressor does not
  support (anything but 8/16 kHz) leaves it off with a `warn`, and never changes the negotiated rate.

### Fixed

- **WebSocket takeover downlink was rendered at the wrong rate.** A server sending playout PCM at
  anything other than the leg's codec rate had it encoded sample-for-sample into the leg's codec, so
  the call heard the right samples at the wrong speed and pitch with no error reported anywhere. The
  downlink is now resampled into the leg's rate before the encode.
- `play_media`'s `duration_ms` was parsed and then dropped. It is now the hard playout cap the
  contract always described — and the only bound, short of a stop, on an endless tone.
- A resampled prompt now emits exactly one egress frame per playout tick. Previously it emitted
  whatever the polyphase resampler happened to produce while advancing the RTP timestamp by a fixed
  increment, so a prompt whose source rate differed from the leg's drifted against its own clock.
- **`ws_uri` on a leg the engine cannot bridge is refused instead of accepted.** A secure or ICE
  offerer carrying `ws_uri` used to return `ok` and produce a call that answered and bridged nothing —
  A's SRTP reached the decoder as ciphertext and the downlink left in the clear. Each unsupported
  shape is now refused at **offer** time with a stable leading reason token, before the controller
  commits to the dialog: `ws-takeover-secure-offerer` / `ws-takeover-ice-offerer` on `offer` and
  `answer`, and `secure-offerer-unsupported` / `ws-takeover-unkeyable` /
  `ws-takeover-ice-unsupported` on `answer_local`. See the matrix in
  [docs/cookbook/voice-ai.md](docs/cookbook/voice-ai.md) and Layer 5e of
  [docs/security-and-nat.md](docs/security-and-nat.md).
- **`answer_local` no longer echoes a secure offerer's own keying back at it.** A secure offer to the
  single-leg IVR / echo / announcement pipeline was answered with the caller's own `a=crypto` /
  `a=fingerprint` copied into the answer, which no media path could back. It is refused.
- **`play_media` on a call with no media actor is refused instead of accepted.** On a crypto bridge
  (`Srtp` / `Dtls`) or a WebSocket takeover there is no pipeline to inject into and none is promoted,
  so the injection landed nowhere while the controller got back an accepted `play_id` and waited for a
  `play_finished` that never came. It now errors, as `play_dtmf` and `silence_media` already did and
  as the control reference already documented.

### Security

- **RTPBleed class: a redirected ICE endpoint had no source gate at all.** The datapath's
  layer-4 ICE gate — media is accepted only from the transport a STUN connectivity check validated
  (RFC 8445 §7) — ran on the in-kernel/relay `Forward` path only. Every userspace consumer receives
  its media as `Redirect` (conference seats, promoted transcode/record/echo/DTMF calls, WebSocket
  takeover legs, the SDES-SRTP and DTLS-SRTP bridges), and each of those re-enforces the layer-2
  *signalled-source* gate itself — which an ICE leg deliberately leaves open (`SourceFilter::Any`),
  because a peer-reflexive check legitimately arrives from a transport the SDP never carried
  (RFC 8445 §7.3.1.3). The two together left an ICE leg on the redirected path with nothing gating
  its source. The sharpest case was an **ice-lite conference seat** — the default posture, no
  `--ice full` — where the room's `ice_pending` gate is never set (it exists for the window before a
  *full* agent selects a pair) so anyone able to reach the seat's UDP port could inject audio into
  the mix every other participant heard. Both datapaths now apply the identical verdict on the
  `Redirect` path (`Inner::ice_gate` in the UDP backend, the `action::REDIRECT` arm of the eBPF
  classifier): an endpoint carrying ICE credentials hands its consumer only the check-validated
  source. Only the *source* is gated — a redirected endpoint is still entitled to non-RTP, so a
  DTLS-SRTP handshake (RFC 5764) and a TURN allocation's own STUN (RFC 5766 §11) are unaffected —
  and STUN itself is exempt so the handshake cannot deadlock. Non-ICE redirected endpoints are
  unchanged. `docs/security-and-nat.md` §4 layers 1/3/4 and 5c/5d updated.

### Documentation

- [Voice AI cookbook](docs/cookbook/voice-ai.md) gains a detector-choice section: the comparison
  table, the 32 ms framing and its latency floor, the measured cost, the leading-run gate, and the
  measured echo-return-loss curve showing why `echo_cancellation` is not optional under barge-in
  (the network still calls far-end speech "speech" down to about −36 dB of ERL — echo of speech is
  speech, and no VAD can substitute for the canceller).

## [0.2.1] — 2026-08-20

### Changed
- Strip the distributed binaries (docker image, `.deb`/`.rpm`, tarballs). The release profile still
  keeps debug symbols for the iai-callgrind perf gate — stripping happens only on the release
  artifacts, shrinking the container image from ~219 MB to ~13 MB (and the packages likewise). No
  code change.

## [0.2.0] — 2026-08-19

The workspace version is `0.2.0` (a single number across every crate, see
[VERSIONING.md](VERSIONING.md)). siphon-rtp is **experimental** — a very large feature surface that
keeps moving and breaking; nothing is production-ready until it has real-traffic soak testing behind
it, and that designation stays through 1.0.0.

### Control plane
- **Native JSON-over-TCP control protocol** (`siphon-rtp-proto`) — length-prefixed
  JSON, request/response correlated by id, async events pushed back, optional
  shared-secret authentication. Verbs: offer, reoffer, ice_candidate, answer,
  answer_local, delete, query, ping, list, statistics, load, node_info,
  drain/undrain, checkpoint, restore, play_media, stop_media, play_dtmf,
  silence/unsilence_media, block/unblock_media, block/unblock_dtmf, echo,
  start/stop_recording, subscribe_request/answer, unsubscribe,
  conference_join/leave/route/bridge, attach/detach_ws_tee. `play_media` accepts
  immediately with a `play_id` and reports its end asynchronously (below). Events:
  dtmf, text, media_timeout, play_finished, active_speaker, call_quality,
  call_summary, ws_tee_started, ws_tee_ended — an unrecognised event tag decodes to
  `Unknown`, so a controller pinned to an older proto never hard-fails against a
  newer engine.
- **rtpengine NG/bencode front-end** (`--ng`, `siphon-rtp-ngcompat`) — drop-in for
  existing Kamailio / OpenSIPS + `mod_rtpengine` deployments, plus siphon-rtp
  extensions (cluster load/node-info/drain, HA checkpoint/restore).

### Media plane
- **UDP datapath** with symmetric-RTP latching — the datapath the default
  `siphon-rtp` binary runs. (The in-kernel XDP datapath ships separately; see the
  XDP entry below.)
- **Codecs**, pure Rust, bit-exact against the reference vectors: G.711 µ/A-law, L16,
  G.722, G.726 (16/24/32/40 kbit/s), GSM Full Rate, comfort noise (RFC 3389), and,
  behind the `amr` feature, AMR-WB (decode and encode all 9 modes) and AMR-NB
  (decode and encode all 8 modes; DTX/SID out of scope).
- **SRTP-SDES** (RFC 3711 / 4568) with anti-replay, and **DTLS-SRTP** (RFC 5764),
  both pure RustCrypto.
- **ICE-lite + STUN** as the default responder posture, with opt-in **consent
  freshness** (RFC 7675, `--ice-consent`: probes the validated candidate pair and
  tears the call down when the peer stops answering), and a **built-in TURN server**
  (RFC 5766 / 8656, coturn REST credentials, `turn:` / `turns:` over UDP/TCP/TLS).
- **Full RFC 8445 ICE agent** behind `--ice-full` (checklists, connectivity checks,
  both roles with 487 role-conflict, peer-reflexive discovery, regular nomination;
  media gated on the selected pair). ICE-lite responder remains the default posture.
  (`siphon-rtp-ice`)
- **Candidate gathering** per leg/component with `--stun-server` (host +
  server-reflexive, RFC 8445 §5.1.1; the built-in TURN server answers Binding,
  RFC 8656 §12).
- **ICE restart** (RFC 8445 §9) via a new `reoffer` control verb — renegotiates on
  the existing media ports (advertised in `node_info` features as `reoffer`).
- **Trickle-ICE receive** (RFC 8838) — new `ice_candidate` control verb;
  `a=ice-options:trickle` / `a=end-of-candidates`. Requires `--ice-full`.
- **RFC 8839 §5.3 ICE-mismatch** detection/signalling.
- **TURN client** (`siphon-rtp-stun/src/turn_client.rs`) for relayed ICE candidates
  (RFC 5766 Allocate/Refresh/CreatePermission/ChannelBind + ChannelData datapath).
  Wired at the engine API level (`Engine::with_turn_server`); not yet exposed as a
  daemon CLI flag.
- **Opus** (RFC 6716 / RFC 7587) — pure-Rust SILK/CELT/Hybrid, decode AND encode
  wired into the codec factory, all five RFC 7587 fmtp parameters honoured,
  advertised in `node_info`. No Cargo feature.
- **DTLS-SRTP media pipeline leg** (`PipelineKind::DtlsMedia`) — a WebRTC/DTLS leg
  can be transcoded, recorded or ws-teed, not only relayed; DTLS-SRTP conference
  participant seating.
- **XDP kernel datapath** shipped as the separate `siphon-rtp-xdp-daemon` binary —
  in-kernel `XDP_TX` fast path, next-hop MAC resolution (rtnetlink/ARP), layer-1..4
  gate enforced in-kernel; plugs into the engine via `run_with_datapath`. Default
  `siphon-rtp` binary stays UDP-only.
- **Real-time text** (RFC 4103 / RFC 9071) — RFC 2198 RED + RFC 4103 T.140
  reassembly; plaintext `m=text` relay and secure SDES-SRTP text; RFC 9071
  multiparty RTT in the conference; text QoS on the HEP wire; text re-anchored on
  the ICE-restart reoffer path.
- **Repeated `offer` on a live call-id hardened** — owner-only, clean replace.
- **RTCP** SR/RR (parse and construct), **jitter buffer + PLC**, **resampler** (AVX2),
  an energy **VAD**, single-channel **noise suppression**, and **echo cancellation**
  (wired on the transcode and WebSocket-bridge paths, not on SRTP/DTLS legs).
- **Conferencing MCU** — N-party mixer with mix-minus-self, active-speaker selection,
  whisper/monitor roles, and room bridging.
- **SIPREC forking** (raw-RTP tee) and **runtime pcap recording**.
- **RTP↔WebSocket bridge** (`ws://` / `wss://`, raw L16 PCM) for voice-AI, in two
  modes. **Takeover** (`ws_uri`) makes the WS server leg A's far side (duplex; the
  A↔B path is not wired), with engine-side turn-taking: a local uplink VAD
  (`ws_vad`) emitting `speech_started` / `speech_stopped` control frames, same-tick
  barge-in (`ws_barge_in`), and echo cancellation of the phone's echo of the AI
  (`echo_cancellation`). **Tee** (`ws_tee` / `attach_ws_tee`) streams a call's audio
  send-only *while it keeps relaying* — one leg's monologue, both legs mixed to mono,
  or both interleaved as stereo L16 — for live transcription, monitoring and
  analytics. The tee taps the same post-decode fan-out SIPREC forks from, so a stream
  is decoded once; a stalled consumer drops tee frames and never the call.
- **Advertised media address + named interfaces** — advertise a public IP in SDP
  decoupled from the bound socket (`--advertise-ip`, for a single-homed host behind
  1:1 NAT such as an Elastic IP: bind private, advertise public, same port), and
  rtpengine-style named interfaces (`[[interface]]` + `default_interface`) selected
  per leg by the control `direction` pair (caller-facing vs callee-facing network).
  Emit-only: the advertised IP never affects the socket bind, the source gate, the
  symmetric-RTP latch, or TURN.

### Operations
- **Prometheus `/metrics` + `/healthz` + `/readyz`**, **HEP/Homer export** with G.107
  MOS, cluster **load / node_info / drain** for rolling upgrades, and warm-standby
  **checkpoint / restore** (plain relay, SDES-SRTP bridge, plaintext transcode, and
  secure transcode; WebSocket and DTLS-SRTP restore are not yet covered).

### Supply chain
- Per-release **SBOM** (SPDX 2.3 + CycloneDX 1.4), a scheduled **cargo-deny** advisory
  audit, and a CI ban list enforcing the **zero C library dependency** rule.

### Dependencies
- rcgen 0.13 → 0.14; base64 0.23 (`siphon-rtp-srtp`); the cargo-minor-patch group
  (tokio, rustls, rustls-pki-types, webpki-roots, futures-util, serde_json,
  thiserror, clap, toml, async-trait); spin unyanked to 0.9.9. Dependabot now
  ignores the aes/ctr 0.9 wave and standalone webrtc-util bumps.
