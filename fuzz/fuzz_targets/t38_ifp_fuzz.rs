#![no_main]

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::{IfpPacket, Syntax};

fuzz_target!(|data: &[u8]| {
    for syntax in [Syntax::Syntax1998, Syntax::Syntax2002] {
        if let Ok(packet) = IfpPacket::decode(data, syntax) {
            // Walk every validated field: the lazy iterator must never stop short or panic.
            for field in packet.fields() {
                let _ = field.data.map(<[u8]>::len);
            }
        }
    }
});
