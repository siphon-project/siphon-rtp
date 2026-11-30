//! The session origin line (`o=`) of an SDP the engine writes or relays.
//!
//! RFC 4566 §5.2: `o=<username> <sess-id> <sess-version> <nettype> <addrtype> <unicast-address>`
//! names the originator of one session description. A relay presents the far party's description,
//! so the far party's origin stays (only its address may be hidden, [`rewrite_origin`]). A
//! description the engine writes itself, as the answerer of a call it terminates, is the engine's
//! own and carries the engine's origin ([`set_origin`]).

use std::net::IpAddr;

use super::{addrtype, CRLF};

/// Apply `map` to the fields of the first well-formed 6-field `o=` line, leaving every other line
/// as it is. `None` when the SDP has no such line, so the caller keeps its text untouched.
fn map_origin_line(sdp: &str, map: impl Fn(&[&str]) -> String) -> Option<String> {
    let mut changed = false;
    let lines: Vec<String> = sdp
        .split('\n')
        .map(|line| {
            let stripped = line.trim_end_matches('\r');
            if !changed {
                if let Some(body) = stripped.strip_prefix("o=") {
                    let fields: Vec<&str> = body.split(' ').collect();
                    // o=<username> <sess-id> <sess-version> <nettype> <addrtype> <unicast-address>
                    if fields.len() == 6 {
                        changed = true;
                        return map(&fields);
                    }
                }
            }
            stripped.to_string()
        })
        .collect();
    changed.then(|| lines.join(CRLF))
}

/// Rewrite the session origin (`o=`) unicast-address to the engine's advertised `address`, honouring
/// rtpengine's `replace: [origin]` so the far side never sees the originator's real IP (topology
/// hiding). Replaces the `<addrtype> <unicast-address>` fields (matching `address`'s family) and
/// keeps the username / session-id / session-version. Best-effort: returns the SDP unchanged if it
/// has no well-formed 6-field `o=` line (RFC 4566 §5.2).
#[must_use]
pub fn rewrite_origin(sdp: &str, address: IpAddr) -> String {
    map_origin_line(sdp, |fields| {
        format!(
            "o={} {} {} IN {} {}",
            fields[0],
            fields[1],
            fields[2],
            addrtype(address),
            address
        )
    })
    .unwrap_or_else(|| sdp.to_string())
}

/// Give `sdp` the engine's own origin: username `-` (RFC 4566 §5.2 for a host with no user ids),
/// the call's `session_id`, the description's `session_version` and the engine's advertised
/// `address`. An answer the engine writes from the caller's offer would otherwise carry the
/// caller's own `o=`, which names the caller as the originator of the engine's description. The
/// session id stays for the life of the session and the version rises by one with every new
/// description the engine produces (RFC 3264 §8). Returns the SDP unchanged if it has no
/// well-formed 6-field `o=` line.
#[must_use]
pub fn set_origin(sdp: &str, session_id: u64, session_version: u64, address: IpAddr) -> String {
    map_origin_line(sdp, |_| {
        format!(
            "o=- {session_id} {session_version} IN {} {address}",
            addrtype(address)
        )
    })
    .unwrap_or_else(|| sdp.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFER: &str = "v=0\r\no=alice 2890 17 IN IP4 198.51.100.7\r\ns=-\r\n\
                         c=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

    #[test]
    fn the_engine_origin_replaces_every_field_of_the_offerers() {
        let address: IpAddr = "203.0.113.5".parse().unwrap();
        let out = set_origin(OFFER, 4611686018427387904, 3, address);
        let line = out.lines().find(|line| line.starts_with("o=")).unwrap();
        let fields: Vec<&str> = line[2..].split(' ').collect();
        assert_eq!(
            fields,
            ["-", "4611686018427387904", "3", "IN", "IP4", "203.0.113.5"]
        );
        assert!(out.contains("c=IN IP4 198.51.100.7"), "c= is not o=: {out}");
        assert!(out.ends_with("RTP/AVP 0\r\n"), "line endings kept: {out:?}");
    }

    #[test]
    fn the_engine_origin_follows_the_address_family() {
        let out = set_origin(OFFER, 9, 1, "2001:db8::1".parse().unwrap());
        assert!(out.contains("o=- 9 1 IN IP6 2001:db8::1\r\n"), "{out}");
    }

    #[test]
    fn an_sdp_without_a_wellformed_origin_is_left_alone() {
        let address: IpAddr = "203.0.113.5".parse().unwrap();
        for sdp in ["v=0\r\ns=-\r\n", "v=0\r\no=- 1 1 IN IP4\r\ns=-\r\n"] {
            assert_eq!(set_origin(sdp, 9, 1, address), sdp);
            assert_eq!(rewrite_origin(sdp, address), sdp);
        }
    }

    #[test]
    fn a_relay_origin_keeps_the_offerers_session_identity() {
        let out = rewrite_origin(OFFER, "203.0.113.5".parse().unwrap());
        assert!(
            out.contains("o=alice 2890 17 IN IP4 203.0.113.5\r\n"),
            "{out}"
        );
    }
}
