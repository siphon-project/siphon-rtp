//! PROXY protocol v1 (text) and v2 (binary) header parsing, plus the trusted-proxy network list.
//!
//! A TLS-terminating proxy that forwards plain TCP to the TURN listener prefixes every connection
//! with one header carrying the client's address (HAProxy "PROXY protocol" specification, versions 1
//! and 2). Without it every allocation, nonce and per-client limit would be keyed on the proxy's own
//! address. The header is honoured only on a connection whose real source is inside a configured
//! [`ProxyNetworks`]; anywhere else it is never looked at, because honouring it from an untrusted
//! source would let any client choose the address it is accounted under.
//!
//! The parser is hand-written from the specification, allocates nothing, and consumes exactly the
//! header, never a byte of the TURN or TLS stream behind it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// The 12-byte version 2 signature (PROXY protocol spec, section 2.2).
pub const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// The version 1 line prefix (spec section 2.1).
const V1_PREFIX: &[u8; 6] = b"PROXY ";

/// A version 1 header is at most 107 bytes including the CRLF (spec section 2.1).
pub const V1_MAX_LENGTH: usize = 107;

/// The version 2 fixed prefix: signature, version and command, family and protocol, length.
const V2_PREFIX_LENGTH: usize = 16;

/// The largest header this server reads, version 2 with TLVs included. The specification's own
/// bound for safe use on TCP is 536 bytes (section 2.2): beyond it a sender is not a proxy.
pub const MAX_HEADER_LENGTH: usize = 536;

/// The bytes a version 2 header may carry after its 16-byte prefix.
const V2_MAX_BODY: usize = MAX_HEADER_LENGTH - V2_PREFIX_LENGTH;

/// How long a trusted source gets to deliver the whole header before the connection is closed.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// What a valid PROXY protocol header said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyHeader {
    /// A version 2 LOCAL command or a version 1 `UNKNOWN` line: the proxy's own connection (a health
    /// check). The receiver uses the real connection endpoints (spec sections 2.1 and 2.2).
    Local,
    /// The connection was relayed for `source` toward `destination`, over TCP.
    Proxy {
        /// The client's address, as the proxy saw it.
        source: SocketAddr,
        /// The address the client connected to on the proxy.
        destination: SocketAddr,
    },
}

/// Why a header was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    /// The first bytes are neither the version 1 prefix nor the version 2 signature.
    #[error("not a PROXY protocol header")]
    BadSignature,
    /// A version 2 header whose version nibble is not 2.
    #[error("unsupported PROXY protocol version")]
    UnsupportedVersion,
    /// A version 2 command that is neither LOCAL nor PROXY.
    #[error("unsupported PROXY protocol command")]
    UnsupportedCommand,
    /// A PROXY command for a family that is not TCP over IPv4 or IPv6 (UNSPEC, a UNIX socket).
    #[error("PROXY protocol address family is not IPv4 or IPv6")]
    UnsupportedFamily,
    /// A PROXY command whose transport is not a stream (UNSPEC or datagram).
    #[error("PROXY protocol transport is not a stream")]
    UnsupportedTransport,
    /// A version 2 length beyond the bytes this server reads.
    #[error("PROXY protocol header is too long")]
    TooLong,
    /// A version 2 length too short for the address block its family needs.
    #[error("PROXY protocol address block is too short")]
    TooShort,
    /// A version 1 line that does not follow `PROXY TCP4|TCP6 src dst sport dport` or `UNKNOWN`.
    #[error("malformed PROXY protocol v1 line")]
    MalformedLine,
    /// A carried source that cannot be a client: unspecified address or port 0.
    #[error("PROXY protocol carries an unusable source address")]
    UnusableSource,
    /// The connection ended inside the header.
    #[error("connection closed inside the PROXY protocol header")]
    Truncated,
    /// The header did not arrive within [`HEADER_TIMEOUT`].
    #[error("timed out waiting for the PROXY protocol header")]
    TimedOut,
}

/// The outcome of [`parse`] over the bytes read so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parse {
    /// A whole header: what it said and how many bytes it took.
    Complete {
        /// The header.
        header: ProxyHeader,
        /// Bytes of the buffer the header occupies.
        consumed: usize,
    },
    /// More bytes are needed; the buffer must reach at least `needed` bytes (at most
    /// [`MAX_HEADER_LENGTH`]) before parsing again is useful.
    Incomplete {
        /// The least total length worth parsing next.
        needed: usize,
    },
    /// The bytes are not, and cannot become, a valid header.
    Invalid(ProxyError),
}

/// Parse a PROXY protocol header from the start of `buffer`.
#[must_use]
pub fn parse(buffer: &[u8]) -> Parse {
    // Below 12 bytes only the prefix of a signature can be judged. 12 is safe to ask for: the
    // shortest v1 line, `PROXY UNKNOWN\r\n`, is 15 bytes and the shortest v2 header is 16.
    let known = buffer.len().min(V2_SIGNATURE.len());
    let could_be_v2 = buffer[..known] == V2_SIGNATURE[..known];
    let could_be_v1 = buffer[..buffer.len().min(V1_PREFIX.len())]
        == V1_PREFIX[..buffer.len().min(V1_PREFIX.len())];
    if could_be_v2 && buffer.len() >= V2_SIGNATURE.len() {
        return parse_v2(buffer);
    }
    if could_be_v1 && buffer.len() >= V1_PREFIX.len() {
        return parse_v1(buffer);
    }
    if (could_be_v2 || could_be_v1) && buffer.len() < V2_SIGNATURE.len() {
        return Parse::Incomplete {
            needed: V2_SIGNATURE.len(),
        };
    }
    Parse::Invalid(ProxyError::BadSignature)
}

/// Version 2 (spec section 2.2): a 16-byte prefix, then `length` bytes of address block and TLVs.
fn parse_v2(buffer: &[u8]) -> Parse {
    if buffer.len() < V2_PREFIX_LENGTH {
        return Parse::Incomplete {
            needed: V2_PREFIX_LENGTH,
        };
    }
    let version_command = buffer[12];
    let family_protocol = buffer[13];
    let body_length = usize::from(u16::from_be_bytes([buffer[14], buffer[15]]));
    // The length is bounded before a single body byte is awaited.
    if body_length > V2_MAX_BODY {
        return Parse::Invalid(ProxyError::TooLong);
    }
    if version_command >> 4 != 2 {
        return Parse::Invalid(ProxyError::UnsupportedVersion);
    }
    let total = V2_PREFIX_LENGTH + body_length;
    if buffer.len() < total {
        return Parse::Incomplete { needed: total };
    }
    let body = &buffer[V2_PREFIX_LENGTH..total];
    let header = match version_command & 0x0F {
        // LOCAL: use the real endpoints and discard the block, whatever family it names.
        0x0 => Ok(ProxyHeader::Local),
        0x1 => decode_v2_address(family_protocol, body),
        _ => Err(ProxyError::UnsupportedCommand),
    };
    match header {
        Ok(header) => Parse::Complete {
            header,
            consumed: total,
        },
        Err(error) => Parse::Invalid(error),
    }
}

/// The address block of a PROXY command: TCP over IPv4 or IPv6, nothing else is meaningful here.
fn decode_v2_address(family_protocol: u8, body: &[u8]) -> Result<ProxyHeader, ProxyError> {
    let (address_length, is_ipv6) = match family_protocol >> 4 {
        0x1 => (12, false),
        0x2 => (36, true),
        // UNSPEC, AF_UNIX (a path, not a client address) and anything undefined.
        _ => return Err(ProxyError::UnsupportedFamily),
    };
    if family_protocol & 0x0F != 0x1 {
        return Err(ProxyError::UnsupportedTransport);
    }
    if body.len() < address_length {
        return Err(ProxyError::TooShort);
    }
    // Anything after the address block is TLVs, skipped (they sit inside the bounded length).
    let (source_ip, destination_ip, ports) = if is_ipv6 {
        (
            IpAddr::from(array::<16>(&body[0..16])),
            IpAddr::from(array::<16>(&body[16..32])),
            &body[32..36],
        )
    } else {
        (
            IpAddr::from(array::<4>(&body[0..4])),
            IpAddr::from(array::<4>(&body[4..8])),
            &body[8..12],
        )
    };
    let source = SocketAddr::new(source_ip, u16::from_be_bytes([ports[0], ports[1]]));
    let destination = SocketAddr::new(destination_ip, u16::from_be_bytes([ports[2], ports[3]]));
    usable(source)?;
    Ok(ProxyHeader::Proxy {
        source,
        destination,
    })
}

/// A fixed-size copy of `bytes`, whose length the caller has already checked.
fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[..N]);
    out
}

/// A client address has a real IP and a real port.
fn usable(source: SocketAddr) -> Result<(), ProxyError> {
    if source.ip().is_unspecified() || source.port() == 0 {
        return Err(ProxyError::UnusableSource);
    }
    Ok(())
}

/// Version 1 (spec section 2.1): `PROXY TCP4|TCP6 src dst sport dport\r\n` or `PROXY UNKNOWN ...\r\n`,
/// 107 bytes at most including the CRLF.
fn parse_v1(buffer: &[u8]) -> Parse {
    let window = &buffer[..buffer.len().min(V1_MAX_LENGTH)];
    let Some(end) = window.windows(2).position(|pair| pair == b"\r\n") else {
        if buffer.len() >= V1_MAX_LENGTH {
            return Parse::Invalid(ProxyError::MalformedLine);
        }
        return Parse::Incomplete {
            needed: buffer.len() + 1,
        };
    };
    let consumed = end + 2;
    match decode_v1_line(&buffer[V1_PREFIX.len()..end]) {
        Ok(header) => Parse::Complete { header, consumed },
        Err(error) => Parse::Invalid(error),
    }
}

fn decode_v1_line(line: &[u8]) -> Result<ProxyHeader, ProxyError> {
    let text = std::str::from_utf8(line).map_err(|_| ProxyError::MalformedLine)?;
    if !text.is_ascii() || text.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(ProxyError::MalformedLine);
    }
    let mut fields = text.split(' ');
    let protocol = fields.next().unwrap_or_default();
    if protocol == "UNKNOWN" {
        // The sender does not know the endpoints: use the real ones, ignore the rest of the line.
        return Ok(ProxyHeader::Local);
    }
    let want_ipv6 = match protocol {
        "TCP4" => false,
        "TCP6" => true,
        _ => return Err(ProxyError::MalformedLine),
    };
    let fields: Vec<&str> = fields.collect();
    let [source_ip, destination_ip, source_port, destination_port] = fields[..] else {
        return Err(ProxyError::MalformedLine);
    };
    let source = v1_endpoint(source_ip, source_port, want_ipv6)?;
    let destination = v1_endpoint(destination_ip, destination_port, want_ipv6)?;
    usable(source)?;
    Ok(ProxyHeader::Proxy {
        source,
        destination,
    })
}

/// One `address port` pair of a v1 line, in the family the protocol token named.
fn v1_endpoint(address: &str, port: &str, want_ipv6: bool) -> Result<SocketAddr, ProxyError> {
    let ip = if want_ipv6 {
        IpAddr::V6(Ipv6Addr::from_str(address).map_err(|_| ProxyError::MalformedLine)?)
    } else {
        IpAddr::V4(Ipv4Addr::from_str(address).map_err(|_| ProxyError::MalformedLine)?)
    };
    // Decimal digits only, no sign and no leading zeros (spec section 2.1).
    let digits_only = !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
    if !digits_only || port.len() > 5 || (port.len() > 1 && port.starts_with('0')) {
        return Err(ProxyError::MalformedLine);
    }
    let port = port.parse::<u16>().map_err(|_| ProxyError::MalformedLine)?;
    Ok(SocketAddr::new(ip, port))
}

/// Read exactly one PROXY protocol header from `reader`, consuming nothing behind it, within
/// [`HEADER_TIMEOUT`].
///
/// # Errors
/// [`ProxyError`] when the bytes are not a valid header, the stream ends inside it, or the time
/// runs out.
pub async fn read_header<R>(reader: &mut R) -> Result<ProxyHeader, ProxyError>
where
    R: AsyncRead + Unpin,
{
    read_header_within(reader, HEADER_TIMEOUT).await
}

/// [`read_header`] with an explicit time limit.
///
/// # Errors
/// As [`read_header`].
pub async fn read_header_within<R>(
    reader: &mut R,
    limit: Duration,
) -> Result<ProxyHeader, ProxyError>
where
    R: AsyncRead + Unpin,
{
    tokio::time::timeout(limit, read_header_bytes(reader))
        .await
        .unwrap_or(Err(ProxyError::TimedOut))
}

async fn read_header_bytes<R>(reader: &mut R) -> Result<ProxyHeader, ProxyError>
where
    R: AsyncRead + Unpin,
{
    // On the stack: the header is read once per connection and costs no allocation.
    let mut buffer = [0u8; MAX_HEADER_LENGTH];
    let mut filled = 0;
    loop {
        match parse(&buffer[..filled]) {
            Parse::Complete { header, .. } => return Ok(header),
            Parse::Invalid(error) => return Err(error),
            Parse::Incomplete { needed } => {
                // Read exactly what the parser asked for, never a byte of the stream behind the
                // header (the TURN framing or the TLS handshake starts right after it).
                let needed = needed.min(MAX_HEADER_LENGTH);
                if needed <= filled {
                    return Err(ProxyError::TooLong);
                }
                reader
                    .read_exact(&mut buffer[filled..needed])
                    .await
                    .map_err(|_| ProxyError::Truncated)?;
                filled = needed;
            }
        }
    }
}

/// Why a network list was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProxyNetworkError {
    /// An entry that is not `address` or `address/prefix`.
    #[error("{0:?} is not an IP address or a CIDR block")]
    Malformed(String),
    /// A prefix longer than the address family allows, or an IPv4-mapped IPv6 block shorter than
    /// `/96` (which covers more than IPv4).
    #[error("prefix of {0:?} is longer than the address family allows, or an IPv4-mapped block shorter than /96")]
    PrefixTooLong(String),
    /// A `/0` block, which would trust every source and so let any client pick its own address.
    #[error("{0:?} trusts every source; a PROXY header from an untrusted client would let it choose the address it is accounted under")]
    TrustsEveryone(String),
}

/// The networks whose connections must open with a PROXY protocol header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyNetworks {
    blocks: Vec<(IpAddr, u8)>,
}

impl ProxyNetworks {
    /// Parse `address` or `address/prefix` entries.
    ///
    /// # Errors
    /// [`ProxyNetworkError`] for a malformed entry or a `/0` block.
    pub fn parse<'a>(
        entries: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, ProxyNetworkError> {
        let mut blocks = Vec::new();
        for entry in entries {
            let (address, prefix) = match entry.split_once('/') {
                Some((address, prefix)) => (address, Some(prefix)),
                None => (entry, None),
            };
            let ip = IpAddr::from_str(address)
                .map_err(|_| ProxyNetworkError::Malformed(entry.to_string()))?;
            let family_bits: u8 = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = match prefix {
                None => family_bits,
                Some(text) => {
                    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(ProxyNetworkError::Malformed(entry.to_string()));
                    }
                    let prefix = text
                        .parse::<u16>()
                        .map_err(|_| ProxyNetworkError::PrefixTooLong(entry.to_string()))?;
                    if prefix > u16::from(family_bits) {
                        return Err(ProxyNetworkError::PrefixTooLong(entry.to_string()));
                    }
                    prefix as u8
                }
            };
            // An IPv4-mapped block (`::ffff:a.b.c.d/n`) is an IPv6 prefix first: its first 96 bits
            // are the mapping, so only `n >= 96` names IPv4 addresses, as IPv4 `/(n - 96)`. A
            // shorter one covers more than IPv4 and is refused (RFC 4291 §2.5.5.2).
            let (ip, prefix) = match ip {
                IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
                    if prefix < 96 {
                        return Err(ProxyNetworkError::PrefixTooLong(entry.to_string()));
                    }
                    (ip.to_canonical(), prefix - 96)
                }
                other => (other, prefix),
            };
            if prefix == 0 {
                return Err(ProxyNetworkError::TrustsEveryone(entry.to_string()));
            }
            blocks.push((ip, prefix));
        }
        Ok(Self { blocks })
    }

    /// Whether no network is trusted (the feature is off).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Whether `ip` is inside a trusted network.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        // An IPv4 client on a dual-stack listener shows up as `::ffff:a.b.c.d`.
        let ip = ip.to_canonical();
        self.blocks
            .iter()
            .any(|(network, prefix)| within(*network, *prefix, ip))
    }
}

/// Whether `ip` is inside `network`/`prefix` (same family only; `prefix` is at least 1).
fn within(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let mask = u32::MAX << (32 - u32::from(prefix));
            u32::from(network) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let mask = u128::MAX << (128 - u32::from(prefix));
            u128::from(network) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn complete(bytes: &[u8]) -> (ProxyHeader, usize) {
        match parse(bytes) {
            Parse::Complete { header, consumed } => (header, consumed),
            other => panic!("expected a complete header, got {other:?}"),
        }
    }

    fn invalid(bytes: &[u8]) -> ProxyError {
        match parse(bytes) {
            Parse::Invalid(error) => error,
            other => panic!("expected an invalid header, got {other:?}"),
        }
    }

    /// A v2 header assembled from its parts: signature, version/command, family/protocol, length,
    /// body.
    fn v2(version_command: u8, family_protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = V2_SIGNATURE.to_vec();
        bytes.push(version_command);
        bytes.push(family_protocol);
        bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    /// 192.0.2.1:51000 to 198.51.100.2:443, written out by hand.
    const IPV4_BLOCK: [u8; 12] = [
        0xC0, 0x00, 0x02, 0x01, 0xC6, 0x33, 0x64, 0x02, 0xC7, 0x38, 0x01, 0xBB,
    ];

    /// The same header as one literal vector, signature included.
    const V2_IPV4: [u8; 28] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00,
        0x0C, 0xC0, 0x00, 0x02, 0x01, 0xC6, 0x33, 0x64, 0x02, 0xC7, 0x38, 0x01, 0xBB,
    ];

    /// 2001:db8::1 port 51000 to 2001:db8::2 port 443.
    const IPV6_BLOCK: [u8; 36] = [
        0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x20, 0x01, 0x0D, 0xB8, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0xC7, 0x38, 0x01, 0xBB,
    ];

    #[test]
    fn a_v2_ipv4_header_carries_the_client_address() {
        assert_eq!(
            complete(&V2_IPV4),
            (
                ProxyHeader::Proxy {
                    source: address("192.0.2.1:51000"),
                    destination: address("198.51.100.2:443"),
                },
                28
            )
        );
    }

    #[test]
    fn a_v2_ipv6_header_carries_the_client_address() {
        let bytes = v2(0x21, 0x21, &IPV6_BLOCK);
        assert_eq!(bytes.len(), 52);
        assert_eq!(
            complete(&bytes),
            (
                ProxyHeader::Proxy {
                    source: address("[2001:db8::1]:51000"),
                    destination: address("[2001:db8::2]:443"),
                },
                52
            )
        );
    }

    #[test]
    fn a_v1_tcp4_line_carries_the_client_address() {
        let line = b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443\r\n";
        assert_eq!(
            complete(line),
            (
                ProxyHeader::Proxy {
                    source: address("192.0.2.1:51000"),
                    destination: address("198.51.100.2:443"),
                },
                line.len()
            )
        );
    }

    #[test]
    fn a_v1_tcp6_line_carries_the_client_address() {
        let line = b"PROXY TCP6 2001:db8::1 2001:db8::2 51000 443\r\n";
        assert_eq!(
            complete(line),
            (
                ProxyHeader::Proxy {
                    source: address("[2001:db8::1]:51000"),
                    destination: address("[2001:db8::2]:443"),
                },
                line.len()
            )
        );
    }

    #[test]
    fn a_v2_local_command_keeps_the_real_address_and_skips_its_block() {
        assert_eq!(
            complete(&v2(0x20, 0x00, &[])),
            (ProxyHeader::Local, V2_PREFIX_LENGTH)
        );
        // A LOCAL header may still carry a block (a TLV or an address); it is discarded, whatever
        // the family says (spec section 2.2).
        assert_eq!(
            complete(&v2(0x20, 0x11, &IPV4_BLOCK)),
            (ProxyHeader::Local, 28)
        );
    }

    #[test]
    fn a_v1_unknown_line_is_the_same_as_local() {
        let line = b"PROXY UNKNOWN\r\n";
        assert_eq!(complete(line), (ProxyHeader::Local, line.len()));
        let with_tail = b"PROXY UNKNOWN ffff::1 ffff::2 1 2\r\n";
        assert_eq!(complete(with_tail), (ProxyHeader::Local, with_tail.len()));
    }

    #[test]
    fn tlvs_after_the_address_block_are_skipped() {
        let mut body = IPV4_BLOCK.to_vec();
        // PP2_TYPE_NOOP (0x04), length 2, two bytes of padding.
        body.extend_from_slice(&[0x04, 0x00, 0x02, 0xAA, 0xBB]);
        let bytes = v2(0x21, 0x11, &body);
        assert_eq!(bytes.len(), 33);
        let (header, consumed) = complete(&bytes);
        assert_eq!(consumed, 33);
        assert_eq!(
            header,
            ProxyHeader::Proxy {
                source: address("192.0.2.1:51000"),
                destination: address("198.51.100.2:443"),
            }
        );
    }

    #[test]
    fn only_the_header_is_consumed_and_the_stream_behind_it_is_left() {
        let mut bytes = V2_IPV4.to_vec();
        bytes.extend_from_slice(&[0x16, 0x03, 0x01]);
        assert_eq!(complete(&bytes).1, 28);
        let mut line = b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443\r\n".to_vec();
        let length = line.len();
        line.extend_from_slice(&[0x00, 0x01]);
        assert_eq!(complete(&line).1, length);
    }

    #[test]
    fn a_prefix_of_a_header_asks_for_more_and_never_succeeds() {
        for length in 0..V2_IPV4.len() {
            assert!(
                matches!(parse(&V2_IPV4[..length]), Parse::Incomplete { .. }),
                "v2 prefix of {length} bytes"
            );
        }
        let line = b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443\r\n";
        for length in 0..line.len() {
            assert!(
                matches!(parse(&line[..length]), Parse::Incomplete { .. }),
                "v1 prefix of {length} bytes"
            );
        }
    }

    #[test]
    fn the_needed_length_is_exact_for_v2_so_nothing_behind_the_header_is_read() {
        assert_eq!(
            parse(&V2_IPV4[..12]),
            Parse::Incomplete {
                needed: V2_PREFIX_LENGTH
            }
        );
        assert_eq!(parse(&V2_IPV4[..16]), Parse::Incomplete { needed: 28 });
        assert_eq!(parse(b"PROXY TCP4 1"), Parse::Incomplete { needed: 13 });
    }

    #[test]
    fn a_wrong_signature_is_refused_at_the_first_wrong_byte() {
        assert_eq!(invalid(b"GET / HTTP/1.1\r\n"), ProxyError::BadSignature);
        assert_eq!(invalid(&[0x16, 0x03, 0x01, 0x02]), ProxyError::BadSignature);
        assert_eq!(invalid(b"\r\n\r\nX"), ProxyError::BadSignature);
        assert_eq!(invalid(b"PROXZ "), ProxyError::BadSignature);
        // A STUN header is not a PROXY header.
        assert_eq!(
            invalid(&[0x00, 0x03, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]),
            ProxyError::BadSignature
        );
    }

    #[test]
    fn a_bad_version_or_command_is_refused() {
        assert_eq!(
            invalid(&v2(0x11, 0x11, &IPV4_BLOCK)),
            ProxyError::UnsupportedVersion
        );
        assert_eq!(
            invalid(&v2(0x31, 0x11, &IPV4_BLOCK)),
            ProxyError::UnsupportedVersion
        );
        assert_eq!(
            invalid(&v2(0x22, 0x11, &IPV4_BLOCK)),
            ProxyError::UnsupportedCommand
        );
        assert_eq!(
            invalid(&v2(0x2F, 0x11, &IPV4_BLOCK)),
            ProxyError::UnsupportedCommand
        );
    }

    #[test]
    fn a_proxy_command_for_unspec_unix_or_an_unknown_family_is_refused() {
        assert_eq!(invalid(&v2(0x21, 0x00, &[])), ProxyError::UnsupportedFamily);
        assert_eq!(
            invalid(&v2(0x21, 0x31, &[0u8; 216])),
            ProxyError::UnsupportedFamily
        );
        assert_eq!(
            invalid(&v2(0x21, 0x41, &IPV4_BLOCK)),
            ProxyError::UnsupportedFamily
        );
    }

    #[test]
    fn a_proxy_command_over_a_datagram_transport_is_refused() {
        assert_eq!(
            invalid(&v2(0x21, 0x12, &IPV4_BLOCK)),
            ProxyError::UnsupportedTransport
        );
        assert_eq!(
            invalid(&v2(0x21, 0x10, &IPV4_BLOCK)),
            ProxyError::UnsupportedTransport
        );
    }

    #[test]
    fn a_length_beyond_the_bound_is_refused_before_any_body_is_read() {
        // 16 + 520 = 536 is the largest total; the prefix alone settles it.
        let mut prefix = V2_SIGNATURE.to_vec();
        prefix.extend_from_slice(&[0x21, 0x11, 0x02, 0x09]); // length 521
        assert_eq!(invalid(&prefix), ProxyError::TooLong);
        let mut prefix = V2_SIGNATURE.to_vec();
        prefix.extend_from_slice(&[0x21, 0x11, 0xFF, 0xFF]);
        assert_eq!(invalid(&prefix), ProxyError::TooLong);
        // 520 is the limit and still fine: ask for the body.
        let mut prefix = V2_SIGNATURE.to_vec();
        prefix.extend_from_slice(&[0x21, 0x11, 0x02, 0x08]);
        assert_eq!(parse(&prefix), Parse::Incomplete { needed: 536 });
    }

    #[test]
    fn an_address_block_shorter_than_its_family_needs_is_refused() {
        assert_eq!(
            invalid(&v2(0x21, 0x11, &IPV4_BLOCK[..11])),
            ProxyError::TooShort
        );
        assert_eq!(
            invalid(&v2(0x21, 0x21, &IPV6_BLOCK[..35])),
            ProxyError::TooShort
        );
        assert_eq!(invalid(&v2(0x21, 0x11, &[])), ProxyError::TooShort);
    }

    #[test]
    fn a_source_that_cannot_be_a_client_is_refused() {
        let mut zero_port = IPV4_BLOCK;
        zero_port[8] = 0;
        zero_port[9] = 0;
        assert_eq!(
            invalid(&v2(0x21, 0x11, &zero_port)),
            ProxyError::UnusableSource
        );
        let mut unspecified = IPV4_BLOCK;
        unspecified[..4].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            invalid(&v2(0x21, 0x11, &unspecified)),
            ProxyError::UnusableSource
        );
        assert_eq!(
            invalid(b"PROXY TCP4 0.0.0.0 198.51.100.2 51000 443\r\n"),
            ProxyError::UnusableSource
        );
    }

    #[test]
    fn malformed_v1_lines_are_refused() {
        for line in [
            &b"PROXY TCP4 192.0.2.1 198.51.100.2 51000\r\n"[..],
            b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443 1\r\n",
            b"PROXY TCP4  192.0.2.1 198.51.100.2 51000 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443 \r\n",
            b"PROXY TCP4 2001:db8::1 198.51.100.2 51000 443\r\n",
            b"PROXY TCP6 192.0.2.1 2001:db8::2 51000 443\r\n",
            b"PROXY TCP4 192.0.2.256 198.51.100.2 51000 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 65536 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 051000 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 +1000 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 -1 443\r\n",
            b"PROXY UDP4 192.0.2.1 198.51.100.2 51000 443\r\n",
            b"PROXY tcp4 192.0.2.1 198.51.100.2 51000 443\r\n",
            b"PROXY \r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 5\r1000 443\r\n",
        ] {
            let outcome = parse(line);
            assert!(
                !matches!(outcome, Parse::Complete { .. }),
                "{:?} must not parse: {outcome:?}",
                String::from_utf8_lossy(line)
            );
        }
        assert_eq!(
            invalid(b"PROXY TCP4 192.0.2.1 198.51.100.2 51000\r\n"),
            ProxyError::MalformedLine
        );
    }

    #[test]
    fn a_v1_line_over_107_bytes_is_refused() {
        let mut line = b"PROXY UNKNOWN ".to_vec();
        line.resize(V1_MAX_LENGTH, b'x');
        // 107 bytes with no CRLF yet: no room left for one.
        assert_eq!(invalid(&line), ProxyError::MalformedLine);
        // 105 bytes of line plus CRLF is exactly 107 and allowed.
        let mut line = b"PROXY UNKNOWN ".to_vec();
        line.resize(V1_MAX_LENGTH - 2, b'x');
        line.extend_from_slice(b"\r\n");
        assert_eq!(complete(&line), (ProxyHeader::Local, V1_MAX_LENGTH));
        // 108 bytes is over, even with the CRLF.
        let mut line = b"PROXY UNKNOWN ".to_vec();
        line.resize(V1_MAX_LENGTH - 1, b'x');
        line.extend_from_slice(b"\r\n");
        assert_eq!(invalid(&line), ProxyError::MalformedLine);
    }

    #[test]
    fn parse_never_panics_on_truncations_and_single_byte_flips_of_valid_headers() {
        let samples: Vec<Vec<u8>> = vec![
            V2_IPV4.to_vec(),
            v2(0x21, 0x21, &IPV6_BLOCK),
            b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443\r\n".to_vec(),
        ];
        for sample in samples {
            for cut in 0..=sample.len() {
                let _ = parse(&sample[..cut]);
            }
            for position in 0..sample.len() {
                for flip in [0x01u8, 0x80, 0xFF] {
                    let mut mutated = sample.clone();
                    mutated[position] ^= flip;
                    let _ = parse(&mutated);
                }
            }
        }
    }

    #[test]
    fn a_valid_header_is_never_reported_longer_than_the_bound() {
        let mut body = IPV4_BLOCK.to_vec();
        body.resize(V2_MAX_BODY, 0);
        let bytes = v2(0x21, 0x11, &body);
        assert_eq!(complete(&bytes).1, MAX_HEADER_LENGTH);
    }

    #[tokio::test]
    async fn read_header_stops_exactly_at_the_end_of_the_header() {
        let mut bytes = V2_IPV4.to_vec();
        bytes.extend_from_slice(&[0xDE, 0xAD]);
        let mut reader = &bytes[..];
        let header = read_header(&mut reader).await.unwrap();
        assert!(matches!(header, ProxyHeader::Proxy { .. }));
        assert_eq!(
            reader,
            &[0xDE, 0xAD],
            "the stream behind the header is untouched"
        );

        let mut bytes = b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443\r\n".to_vec();
        bytes.extend_from_slice(&[0xBE, 0xEF]);
        let mut reader = &bytes[..];
        read_header(&mut reader).await.unwrap();
        assert_eq!(reader, &[0xBE, 0xEF]);
    }

    #[tokio::test]
    async fn read_header_reports_truncation_and_garbage() {
        let mut reader = &V2_IPV4[..20];
        assert_eq!(read_header(&mut reader).await, Err(ProxyError::Truncated));
        let mut reader = &b"PROXY TCP4 192.0.2"[..];
        assert_eq!(read_header(&mut reader).await, Err(ProxyError::Truncated));
        let mut reader = &b""[..];
        assert_eq!(read_header(&mut reader).await, Err(ProxyError::Truncated));
        let mut reader = &b"GET / HTTP/1.1\r\n\r\n"[..];
        assert_eq!(
            read_header(&mut reader).await,
            Err(ProxyError::BadSignature)
        );
    }

    #[tokio::test]
    async fn read_header_gives_up_on_a_stalled_sender() {
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut client, &V2_IPV4[..10])
            .await
            .unwrap();
        assert_eq!(
            read_header_within(&mut server, Duration::from_millis(100)).await,
            Err(ProxyError::TimedOut)
        );
    }

    #[test]
    fn networks_parse_cidr_blocks_and_bare_addresses() {
        let networks =
            ProxyNetworks::parse(["192.0.2.0/24", "198.51.100.7", "2001:db8::/32"]).unwrap();
        assert!(!networks.is_empty());
        assert!(networks.contains("192.0.2.200".parse().unwrap()));
        assert!(!networks.contains("192.0.3.1".parse().unwrap()));
        assert!(networks.contains("198.51.100.7".parse().unwrap()));
        assert!(!networks.contains("198.51.100.8".parse().unwrap()));
        assert!(networks.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!networks.contains("2001:db9::1".parse().unwrap()));
        // Families never match across.
        assert!(!networks.contains("::ffff:203.0.113.1".parse().unwrap()));
    }

    #[test]
    fn an_ipv4_mapped_source_is_matched_as_the_ipv4_address() {
        let networks = ProxyNetworks::parse(["192.0.2.0/24"]).unwrap();
        assert!(networks.contains("::ffff:192.0.2.9".parse().unwrap()));
        assert!(!networks.contains("::ffff:192.0.3.9".parse().unwrap()));
    }

    #[test]
    fn host_bits_in_a_block_are_masked() {
        let networks = ProxyNetworks::parse(["192.0.2.77/24"]).unwrap();
        assert!(networks.contains("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn a_bad_network_entry_is_refused() {
        for entry in [
            "",
            "nonsense",
            "192.0.2.0/",
            "192.0.2.0/x",
            "192.0.2.0/-1",
            "/24",
        ] {
            assert!(
                matches!(
                    ProxyNetworks::parse([entry]),
                    Err(ProxyNetworkError::Malformed(_))
                ),
                "{entry:?}"
            );
        }
        assert!(matches!(
            ProxyNetworks::parse(["192.0.2.0/33"]),
            Err(ProxyNetworkError::PrefixTooLong(_))
        ));
        assert!(matches!(
            ProxyNetworks::parse(["2001:db8::/129"]),
            Err(ProxyNetworkError::PrefixTooLong(_))
        ));
    }

    #[test]
    fn a_block_that_trusts_everyone_is_refused() {
        assert!(matches!(
            ProxyNetworks::parse(["0.0.0.0/0"]),
            Err(ProxyNetworkError::TrustsEveryone(_))
        ));
        assert!(matches!(
            ProxyNetworks::parse(["192.0.2.0/24", "::/0"]),
            Err(ProxyNetworkError::TrustsEveryone(_))
        ));
    }

    #[test]
    fn an_ipv4_mapped_block_is_read_as_an_ipv6_prefix_then_mapped_to_ipv4() {
        // /96 + n of ::ffff:a.b.c.d is IPv4 /n.
        let block = ProxyNetworks::parse(["::ffff:192.0.2.0/120"]).unwrap();
        assert!(block.contains("192.0.2.77".parse().unwrap()));
        assert!(block.contains("::ffff:192.0.2.77".parse().unwrap()));
        assert!(!block.contains("192.0.3.1".parse().unwrap()));
        let host = ProxyNetworks::parse(["::ffff:192.0.2.9/128"]).unwrap();
        assert!(host.contains("192.0.2.9".parse().unwrap()));
        assert!(!host.contains("192.0.2.10".parse().unwrap()));
        let wide = ProxyNetworks::parse(["::ffff:10.0.0.0/104"]).unwrap();
        assert!(wide.contains("10.255.0.1".parse().unwrap()));
        assert!(!wide.contains("11.0.0.1".parse().unwrap()));
    }

    #[test]
    fn a_mapped_block_shorter_than_96_bits_is_refused() {
        assert!(matches!(
            ProxyNetworks::parse(["::ffff:192.0.2.0/95"]),
            Err(ProxyNetworkError::PrefixTooLong(_))
        ));
        // /96 is every IPv4 address.
        assert!(matches!(
            ProxyNetworks::parse(["::ffff:0.0.0.0/96"]),
            Err(ProxyNetworkError::TrustsEveryone(_))
        ));
    }

    #[test]
    fn an_empty_list_trusts_nothing() {
        let networks = ProxyNetworks::parse([]).unwrap();
        assert!(networks.is_empty());
        assert!(!networks.contains("127.0.0.1".parse().unwrap()));
    }
}
