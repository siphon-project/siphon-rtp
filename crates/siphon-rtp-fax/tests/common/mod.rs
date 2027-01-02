//! Shared by the tests that replay the spandsp T.38 fixture sessions.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod raster;
pub mod tiff;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use siphon_rtp_fax::t30::{FcdFrame, Fcf, Frame, PartialPageSignal};
use siphon_rtp_fax::{
    FieldType, HdlcAssembler, HdlcEvent, IfpPacket, Indicator, MessageType, Syntax,
};

/// One logged IFP packet. Side `A` is spandsp's sender, `B` its receiver, and `a` a packet of the
/// sender's that the session lost on the way.
pub struct Packet {
    pub millis: u64,
    pub side: char,
    /// How many copies were sent under the packet's sequence number.
    pub copies: usize,
    pub ifp: Vec<u8>,
}

/// The packets of a fixture session in the order they were logged, one per sequence number.
pub fn read_log(case: &str) -> Vec<Packet> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/t38")
        .join(case)
        .join("ifp.log");
    let mut packets: Vec<Packet> = Vec::new();
    let mut last: Option<(char, u16)> = None;
    for line in fs::read_to_string(path).unwrap().lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let side = fields[1].chars().next().unwrap();
        let sequence: u16 = fields[2].parse().unwrap();
        // Repeats share their packet's sequence number; UDPTL delivers one copy.
        if last == Some((side, sequence)) {
            if let Some(packet) = packets.last_mut() {
                packet.copies += 1;
            }
            continue;
        }
        last = Some((side, sequence));
        let hex = fields[3];
        packets.push(Packet {
            // 8 kHz sample clock to milliseconds.
            millis: fields[0].parse::<u64>().unwrap() / 8,
            side,
            copies: 1,
            ifp: (0..hex.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
                .collect(),
        });
    }
    packets
}

/// The frames spandsp's receiver (side B) sent, grouped into bursts the way it sent them.
pub fn spandsp_bursts(packets: &[Packet], syntax: Syntax) -> Vec<Vec<Vec<u8>>> {
    bursts(
        packets
            .iter()
            .filter(|packet| packet.side == 'B')
            .map(|packet| packet.ifp.as_slice()),
        syntax,
    )
}

/// The HDLC frames in a sequence of IFP packets, grouped into bursts by their signal end.
pub fn bursts<'a>(ifps: impl Iterator<Item = &'a [u8]>, syntax: Syntax) -> Vec<Vec<Vec<u8>>> {
    let mut assembler = HdlcAssembler::new();
    let mut bursts = Vec::new();
    let mut burst = Vec::new();
    for ifp in ifps {
        let decoded = IfpPacket::decode(ifp, syntax).unwrap();
        for field in decoded.fields() {
            if let Some(HdlcEvent::Frame { octets, signal_end }) = assembler.push(field) {
                burst.push(octets.to_vec());
                if signal_end {
                    bursts.push(std::mem::take(&mut burst));
                }
            }
        }
    }
    bursts
}

pub fn fcfs(bursts: &[Vec<Vec<u8>>]) -> Vec<Vec<Fcf>> {
    bursts
        .iter()
        .map(|burst| {
            burst
                .iter()
                .map(|octets| Frame::parse(octets).unwrap().fcf)
                .collect()
        })
        .collect()
}

/// Our responses against spandsp's receiver's: the same FCFs burst for burst, the same CSI, and
/// every burst after the identification octet for octet (X clear, final bit set, the same PPR maps).
pub fn check_responses(case: &str, ours: &[Vec<Vec<u8>>], theirs: &[Vec<Vec<u8>>]) {
    assert_eq!(
        fcfs(ours),
        fcfs(theirs),
        "{case}: our responses vs spandsp's receiver"
    );
    assert_eq!(ours[0][0], theirs[0][0], "{case}: CSI");
    assert_eq!(ours[1..], theirs[1..], "{case}: every response after DIS");
}

/// The T.4 data of every FCD frame the sender sent, in order: the document of a session in which
/// no frame was sent twice.
pub fn sent_fcd_data(packets: &[Packet], syntax: Syntax) -> Vec<u8> {
    let mut assembler = HdlcAssembler::new();
    let mut document = Vec::new();
    for packet in packets.iter().filter(|packet| packet.side == 'A') {
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        for field in decoded.fields() {
            if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                let frame = Frame::parse(octets).unwrap();
                if frame.fcf == Fcf::Fcd {
                    document.extend_from_slice(FcdFrame::parse(frame.fif).unwrap().data);
                }
            }
        }
    }
    document
}

/// The sender's packets: those that arrived (`A`) and those lost on the way (`a`), which it sent
/// all the same.
pub fn sent_by_sender(packet: &Packet) -> bool {
    matches!(packet.side, 'A' | 'a')
}

/// Each page's coded data as spandsp's sender cut it into FCD frames: every frame of every block
/// once (a frame sent again is the same frame), in block and frame order. A partial page's frames
/// belong to the PPS that follows them.
pub fn sender_pages(packets: &[Packet], syntax: Syntax) -> Vec<Vec<u8>> {
    let mut assembler = HdlcAssembler::new();
    let mut pending: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut frames: BTreeMap<(u8, u8, u8), Vec<u8>> = BTreeMap::new();
    for packet in packets.iter().filter(|packet| sent_by_sender(packet)) {
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        for field in decoded.fields() {
            let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) else {
                continue;
            };
            let frame = Frame::parse(octets).unwrap();
            match frame.fcf {
                Fcf::Fcd => {
                    let fcd = FcdFrame::parse(frame.fif).unwrap();
                    pending.push((fcd.number, fcd.data.to_vec()));
                }
                Fcf::Pps => {
                    let pps = PartialPageSignal::parse(frame.fif).unwrap();
                    for (number, data) in pending.drain(..) {
                        frames.entry((pps.page, pps.block, number)).or_insert(data);
                    }
                }
                _ => {}
            }
        }
    }
    let mut pages: Vec<Vec<u8>> = Vec::new();
    for ((page, _, _), data) in frames {
        if pages.len() <= usize::from(page) {
            pages.resize(usize::from(page) + 1, Vec::new());
        }
        pages[usize::from(page)].extend_from_slice(&data);
    }
    pages
}

/// The frames spandsp's sender sent, grouped into bursts the way it sent them.
pub fn spandsp_sender_bursts(packets: &[Packet], syntax: Syntax) -> Vec<Vec<Vec<u8>>> {
    bursts(
        packets
            .iter()
            .filter(|packet| sent_by_sender(packet))
            .map(|packet| packet.ifp.as_slice()),
        syntax,
    )
}

/// The training indicators spandsp's sender sent, in order.
pub fn spandsp_trainings(packets: &[Packet], syntax: Syntax) -> Vec<Indicator> {
    packets
        .iter()
        .filter(|packet| sent_by_sender(packet))
        .filter_map(
            |packet| match IfpPacket::decode(&packet.ifp, syntax).ok()?.message {
                MessageType::Indicator(indicator)
                    if !matches!(
                        indicator,
                        Indicator::NoSignal | Indicator::Cng | Indicator::V21Preamble
                    ) =>
                {
                    Some(indicator)
                }
                _ => None,
            },
        )
        .collect()
}

/// The non-ECM data of each high-speed signal the sender sent, in order: the training check after
/// each DCS, then the pages. A signal ends at its `t4-non-ecm-sig-end` field (T.38 §7.4).
pub fn sender_non_ecm_signals(packets: &[Packet], syntax: Syntax) -> Vec<Vec<u8>> {
    let mut signals = Vec::new();
    let mut current = Vec::new();
    for packet in packets.iter().filter(|packet| sent_by_sender(packet)) {
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        for field in decoded.fields() {
            match field.field_type {
                FieldType::T4NonEcmData => {
                    current.extend_from_slice(field.data.unwrap_or_default())
                }
                FieldType::T4NonEcmSignalEnd => {
                    current.extend_from_slice(field.data.unwrap_or_default());
                    signals.push(std::mem::take(&mut current));
                }
                _ => {}
            }
        }
    }
    signals
}
