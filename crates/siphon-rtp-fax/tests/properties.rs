//! Structural invariants of the T.38 codecs over arbitrary inputs.
//!
//! These are not the conformance oracle (the Wireshark-checked vectors in the unit tests are): they
//! pin that the decoders are total over hostile bytes and that our encoder and decoder agree on
//! every value the encoder accepts.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use siphon_rtp_fax::{
    DataField, DataRate, FieldType, IfpPacket, Indicator, MessageType, Syntax, UdptlPacket,
    UdptlReceiver, UdptlSender,
};

fn syntax() -> impl Strategy<Value = Syntax> {
    prop_oneof![Just(Syntax::Syntax1998), Just(Syntax::Syntax2002)]
}

const INDICATORS: [Indicator; 23] = [
    Indicator::NoSignal,
    Indicator::Cng,
    Indicator::Ced,
    Indicator::V21Preamble,
    Indicator::V27Training2400,
    Indicator::V27Training4800,
    Indicator::V29Training7200,
    Indicator::V29Training9600,
    Indicator::V17ShortTraining7200,
    Indicator::V17LongTraining7200,
    Indicator::V17ShortTraining9600,
    Indicator::V17LongTraining9600,
    Indicator::V17ShortTraining12000,
    Indicator::V17LongTraining12000,
    Indicator::V17ShortTraining14400,
    Indicator::V17LongTraining14400,
    Indicator::V8Ansam,
    Indicator::V8Signal,
    Indicator::V34ControlChannel1200,
    Indicator::V34PrimaryChannel,
    Indicator::V34ControlChannelRetrain,
    Indicator::V33Training12000,
    Indicator::V33Training14400,
];

const RATES: [DataRate; 15] = [
    DataRate::V21,
    DataRate::V27At2400,
    DataRate::V27At4800,
    DataRate::V29At7200,
    DataRate::V29At9600,
    DataRate::V17At7200,
    DataRate::V17At9600,
    DataRate::V17At12000,
    DataRate::V17At14400,
    DataRate::V8,
    DataRate::V34PrimaryRate,
    DataRate::V34ControlChannel1200,
    DataRate::V34PrimaryChannel,
    DataRate::V33At12000,
    DataRate::V33At14400,
];

const FIELD_TYPES: [FieldType; 12] = [
    FieldType::HdlcData,
    FieldType::HdlcSignalEnd,
    FieldType::HdlcFcsOk,
    FieldType::HdlcFcsBad,
    FieldType::HdlcFcsOkSignalEnd,
    FieldType::HdlcFcsBadSignalEnd,
    FieldType::T4NonEcmData,
    FieldType::T4NonEcmSignalEnd,
    FieldType::CmMessage,
    FieldType::JmMessage,
    FieldType::CiMessage,
    FieldType::V34Rate,
];

fn message() -> impl Strategy<Value = MessageType> {
    prop_oneof![
        prop::sample::select(&INDICATORS[..]).prop_map(MessageType::Indicator),
        prop::sample::select(&RATES[..]).prop_map(MessageType::Data),
    ]
}

fn fields() -> impl Strategy<Value = Vec<(FieldType, Option<Vec<u8>>)>> {
    prop::collection::vec(
        (
            prop::sample::select(&FIELD_TYPES[..]),
            prop::option::of(prop::collection::vec(any::<u8>(), 1..300)),
        ),
        0..8,
    )
}

proptest! {
    #[test]
    fn ifp_decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..64), syntax in syntax()) {
        if let Ok(packet) = IfpPacket::decode(&bytes, syntax) {
            // A successful decode yields exactly the validated fields, without stopping early.
            let count = packet.fields().len();
            prop_assert_eq!(packet.fields().count(), count);
        }
    }

    #[test]
    fn udptl_decode_and_receive_never_panic(datagrams in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 1..16)) {
        let mut receiver = UdptlReceiver::new();
        for datagram in &datagrams {
            if let Ok(packet) = UdptlPacket::decode(datagram) {
                receiver.receive(&packet, |_, ifp| {
                    let _ = IfpPacket::decode(ifp, Syntax::Syntax2002);
                    let _ = IfpPacket::decode(ifp, Syntax::Syntax1998);
                });
            }
        }
    }

    #[test]
    fn every_encodable_ifp_decodes_to_itself(message in message(), fields in fields(), syntax in syntax()) {
        let borrowed: Vec<DataField<'_>> = fields
            .iter()
            .map(|(field_type, data)| DataField { field_type: *field_type, data: data.as_deref() })
            .collect();
        let mut out = Vec::new();
        match IfpPacket::encode(message, &borrowed, syntax, &mut out) {
            Ok(()) => {
                let decoded = IfpPacket::decode(&out, syntax).expect("our own encoding decodes");
                prop_assert_eq!(decoded.message, message);
                prop_assert!(decoded.fields().eq(borrowed.iter().copied()));
            }
            // Only the 1998 syntax refuses values, and only extension ones.
            Err(_) => {
                prop_assert_eq!(syntax, Syntax::Syntax1998);
                prop_assert!(out.is_empty());
            }
        }
    }

    #[test]
    fn sender_datagrams_decode_and_respect_the_peer_limit(
        primaries in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..200), 1..20),
        depth in 0usize..5,
        limit in 220usize..1500,
    ) {
        let mut sender = UdptlSender::new(depth, limit);
        let mut receiver = UdptlReceiver::new();
        let mut delivered = Vec::new();
        for primary in &primaries {
            let mut out = Vec::new();
            let sequence = sender.encode(primary, &mut out).expect("fits the limit");
            prop_assert!(out.len() <= limit);
            let packet = UdptlPacket::decode(&out).expect("our own datagram decodes");
            prop_assert_eq!(packet.sequence, sequence);
            receiver.receive(&packet, |_, ifp| delivered.push(ifp.to_vec()));
        }
        prop_assert_eq!(delivered, primaries);
    }
}
