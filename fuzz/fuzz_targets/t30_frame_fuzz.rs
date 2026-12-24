#![no_main]

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::t30::{
    ecm, ident, Capabilities, FcdFrame, Fcf, Frame, PartialPageRequest, PartialPageSignal,
};
use siphon_rtp_fax::{DataField, FieldType, HdlcAssembler, HdlcEvent};

fn parse_fif(fcf: Option<Fcf>, fif: &[u8]) {
    let mut number = String::new();
    match fcf {
        Some(Fcf::Dis | Fcf::Dtc | Fcf::Dcs) | None => {
            if let Ok(capabilities) = Capabilities::parse(fif) {
                let _ = capabilities.signalling_rate();
                let _ = capabilities.modem_capability();
                for bit in 0..=130 {
                    let _ = capabilities.bit(bit);
                }
                for first in 0..=130 {
                    let _ = capabilities.field(first, 8);
                }
            }
        }
        _ => {}
    }
    if matches!(fcf, Some(Fcf::Csi | Fcf::Tsi | Fcf::Cig) | None) {
        let _ = ident::decode(fif, &mut number);
    }
    if matches!(fcf, Some(Fcf::Fcd) | None) {
        let _ = FcdFrame::parse(fif);
    }
    if matches!(fcf, Some(Fcf::Pps) | None) {
        let _ = PartialPageSignal::parse(fif);
    }
    if matches!(fcf, Some(Fcf::Ppr) | None) {
        if let Ok(request) = PartialPageRequest::parse(fif) {
            let _ = request.requested_count(256);
        }
    }
    if matches!(fcf, Some(Fcf::Eor) | None) {
        let _ = ecm::parse_end_of_retransmission(fif);
    }
    if matches!(fcf, Some(Fcf::Ctc) | None) {
        let _ = ecm::parse_continue_to_correct(fif);
    }
}

const FIELD_TYPES: [FieldType; 8] = [
    FieldType::HdlcData,
    FieldType::HdlcSignalEnd,
    FieldType::HdlcFcsOk,
    FieldType::HdlcFcsBad,
    FieldType::HdlcFcsOkSignalEnd,
    FieldType::HdlcFcsBadSignalEnd,
    FieldType::T4NonEcmData,
    FieldType::T4NonEcmSignalEnd,
];

// The whole input as one frame and as every FIF; then the same bytes as a stream of data fields
// (a type octet and a length octet before each chunk) through the assembler, parsing what it yields.
// A type octet of 0xFF stands for packets lost in between.
fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = Frame::parse(data) {
        parse_fif(Some(frame.fcf), frame.fif);
    }
    parse_fif(None, data);

    let mut assembler = HdlcAssembler::new();
    let mut rest = data;
    while let [kind, length, tail @ ..] = rest {
        let take = usize::from(*length).min(tail.len());
        let (chunk, next) = tail.split_at(take);
        rest = next;
        if *kind == 0xFF {
            assembler.lost();
            continue;
        }
        let field = DataField {
            field_type: FIELD_TYPES[usize::from(*kind) % FIELD_TYPES.len()],
            data: (!chunk.is_empty()).then_some(chunk),
        };
        if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
            if let Ok(frame) = Frame::parse(octets) {
                parse_fif(Some(frame.fcf), frame.fif);
            }
        }
    }
});
