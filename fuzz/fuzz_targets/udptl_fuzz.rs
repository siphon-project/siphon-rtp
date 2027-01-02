#![no_main]

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::{ErrorRecovery, IfpPacket, Syntax, UdptlPacket, UdptlReceiver};

// The input is split on each 0xFF octet into a sequence of datagrams, so the receiver's gap recovery
// and sequence handling see hostile streams, not just single packets.
fuzz_target!(|data: &[u8]| {
    let mut receiver = UdptlReceiver::new();
    for datagram in data.split(|byte| *byte == 0xff) {
        let Ok(packet) = UdptlPacket::decode(datagram) else {
            continue;
        };
        if let ErrorRecovery::Fec { data, .. } = packet.recovery {
            for octets in data {
                let _ = octets.len();
            }
        }
        receiver.receive(&packet, |_, ifp| {
            for syntax in [Syntax::Syntax1998, Syntax::Syntax2002] {
                if let Ok(decoded) = IfpPacket::decode(ifp, syntax) {
                    for field in decoded.fields() {
                        let _ = field.data.map(<[u8]>::len);
                    }
                }
            }
        });
    }
});
