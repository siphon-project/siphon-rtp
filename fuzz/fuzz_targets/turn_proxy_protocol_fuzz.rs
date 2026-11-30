#![no_main]
//! Fuzz the PROXY protocol v1/v2 header parser the TURN TCP and TLS listeners run on every
//! connection from a trusted proxy, and the trusted-network list parser behind the option.
//!
//! House rule: bytes off the network must decode-or-error. Never panic, never read out of bounds,
//! never spin. Beyond that this target asserts the parser's own contract: a complete header never
//! claims more bytes than it was given or than the 536-byte bound, an incomplete one never asks for
//! more than the bound, and a carried source is always a usable client address.

use libfuzzer_sys::fuzz_target;
use siphon_rtp_turn::proxy_protocol::{self, Parse, ProxyHeader};
use siphon_rtp_turn::ProxyNetworks;

fuzz_target!(|data: &[u8]| {
    match proxy_protocol::parse(data) {
        Parse::Complete { header, consumed } => {
            assert!(consumed <= data.len());
            assert!(consumed <= proxy_protocol::MAX_HEADER_LENGTH);
            if let ProxyHeader::Proxy { source, .. } = header {
                assert!(!source.ip().is_unspecified() && source.port() != 0);
            }
            // The same header followed by anything parses to the same result.
            let mut longer = data[..consumed].to_vec();
            longer.extend_from_slice(b"\x16\x03\x01trailing");
            assert_eq!(
                proxy_protocol::parse(&longer),
                Parse::Complete { header, consumed }
            );
        }
        Parse::Incomplete { needed } => {
            assert!(needed > data.len() && needed <= proxy_protocol::MAX_HEADER_LENGTH);
        }
        Parse::Invalid(_) => {}
    }

    // The network list: any text is accepted or refused, and a parsed list answers `contains`.
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(networks) = ProxyNetworks::parse(text.split(',')) {
            let _ = networks.contains(std::net::IpAddr::from([192, 0, 2, 1]));
            let _ = networks.contains(std::net::IpAddr::from([0u16, 0, 0, 0, 0, 0xffff, 0xc000, 0x201]));
        }
    }
});
