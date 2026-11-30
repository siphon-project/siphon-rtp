//! Replying from the address a datagram arrived on (RFC 8489 §6.3).
//!
//! A UDP socket bound to the wildcard address answers with whatever source the routing table prefers
//! for the peer. That is wrong whenever the request reached a different local address: loopback next
//! to a NIC, a VIP, a secondary address, a multi-homed host. A STUN or TURN client discards a response
//! that does not come from the transport address it sent the request to, and retransmits forever.
//!
//! On Linux this module turns on `IP_PKTINFO` / `IPV6_RECVPKTINFO`, receives with `recvmsg(2)` to learn
//! each datagram's destination address and interface, and answers with `sendmsg(2)` carrying a
//! matching packet-info control message so the kernel uses that address as the source. A socket bound
//! to a specific address is left alone: its source is already fixed. On every other platform the
//! functions fall back to plain `recv_from` / `send_to` (the source then follows the routing table),
//! which is the behaviour before this module existed.

use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::net::UdpSocket;

/// The local end of a received datagram: the address it was sent to and the interface it came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAddress {
    /// The destination address of the datagram (the source a reply must carry).
    pub ip: IpAddr,
    /// The index of the receiving interface (0 when unknown). Only an IPv6 reply uses it, and only for
    /// a link-local address, which is ambiguous without a scope.
    pub interface: u32,
}

/// One received datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    /// Bytes written into the caller's buffer.
    pub length: usize,
    /// The sender.
    pub source: SocketAddr,
    /// The local address the datagram reached, when the socket reports it (see [`enable`]).
    pub local: Option<LocalAddress>,
}

/// Ask the kernel to report the destination address of every datagram `socket` receives.
///
/// Returns whether the report was enabled: `Ok(false)` for a socket bound to a specific address (its
/// replies already carry that source) and on platforms without packet info.
///
/// # Errors
/// The `setsockopt` failure, when the kernel refuses the option on a wildcard socket.
pub fn enable(socket: &UdpSocket) -> io::Result<bool> {
    imp::enable(socket)
}

/// Receive one datagram together with the local address it reached.
///
/// Cancel-safe: a dropped future consumes no datagram.
///
/// # Errors
/// The receive error from the socket.
pub async fn recv_from(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<Received> {
    imp::recv_from(socket, buffer).await
}

/// Send `datagram` to `peer`, with `local` as the source address when it is known (RFC 8489 §6.3).
///
/// With `local` of `None` this is a plain `send_to`. When the kernel refuses the chosen source (the
/// address was removed since the request arrived) the datagram is sent with the routing-table source
/// instead: an answer from the wrong address beats silence.
///
/// # Errors
/// The send error from the socket.
pub async fn send_from(
    socket: &UdpSocket,
    datagram: &[u8],
    peer: SocketAddr,
    local: Option<LocalAddress>,
) -> io::Result<usize> {
    imp::send_from(socket, datagram, peer, local).await
}

#[cfg(target_os = "linux")]
mod imp {
    #![allow(
        unsafe_code,
        reason = "recvmsg/sendmsg with IP_PKTINFO control messages have no std, tokio or socket2 \
                  binding; each call carries its own SAFETY argument"
    )]

    use std::io;
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsRawFd, RawFd};

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use super::{LocalAddress, Received};

    /// Room for one `in_pktinfo` plus one `in6_pktinfo` control message with their headers and
    /// padding (32 + 40 bytes on 64-bit Linux), with headroom for ancillary data the kernel emits
    /// before them when other receive options are on the socket (timestamps alone take 96 bytes).
    /// A truncation is still detected through `MSG_CTRUNC` and logged rather than mistaken for a
    /// datagram that carried no packet-info.
    const CONTROL_LEN: usize = 512;

    /// A control-message buffer, aligned for `cmsghdr`.
    #[repr(C, align(8))]
    struct Control([u8; CONTROL_LEN]);

    impl Control {
        fn new() -> Self {
            Self([0; CONTROL_LEN])
        }
    }

    pub(super) fn enable(socket: &UdpSocket) -> io::Result<bool> {
        let local = socket.local_addr()?;
        if !local.ip().is_unspecified() {
            return Ok(false);
        }
        let descriptor = socket.as_raw_fd();
        if local.is_ipv6() {
            set_flag(descriptor, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)?;
            // A dual-stack socket reports the destination of an IPv4 datagram through IP_PKTINFO
            // (the datagram is not an IPv6 one). A v6-only socket may refuse it; that is fine.
            let _ = set_flag(descriptor, libc::IPPROTO_IP, libc::IP_PKTINFO);
        } else {
            set_flag(descriptor, libc::IPPROTO_IP, libc::IP_PKTINFO)?;
        }
        Ok(true)
    }

    fn set_flag(descriptor: RawFd, level: libc::c_int, option: libc::c_int) -> io::Result<()> {
        let enabled: libc::c_int = 1;
        // SAFETY: `descriptor` is the open descriptor of a socket the caller borrows for the call;
        // the option value is a live `c_int` and its exact size is passed.
        let result = unsafe {
            libc::setsockopt(
                descriptor,
                level,
                option,
                std::ptr::from_ref(&enabled).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) async fn recv_from(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<Received> {
        socket
            .async_io(Interest::READABLE, || {
                receive(socket.as_raw_fd(), &mut *buffer)
            })
            .await
    }

    pub(super) async fn send_from(
        socket: &UdpSocket,
        datagram: &[u8],
        peer: SocketAddr,
        local: Option<LocalAddress>,
    ) -> io::Result<usize> {
        let Some(local) = local else {
            return socket.send_to(datagram, peer).await;
        };
        let attempt = socket
            .async_io(Interest::WRITABLE, || {
                send(socket.as_raw_fd(), datagram, peer, local)
            })
            .await;
        match attempt {
            Err(error) if error.kind() != io::ErrorKind::WouldBlock => {
                tracing::debug!(%peer, source = %local.ip, %error, "reply with a pinned source failed; using the routed source");
                socket.send_to(datagram, peer).await
            }
            other => other,
        }
    }

    /// One non-blocking `recvmsg`: the datagram, its sender and the packet-info control message.
    fn receive(descriptor: RawFd, buffer: &mut [u8]) -> io::Result<Received> {
        let mut control = Control::new();
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        // SAFETY: the closure receives pointers to a storage and length that live for the call. The
        // `msghdr` points at the storage, at `iov` (which points into `buffer`) and at `control`, all
        // of which outlive the `recvmsg` call, and the lengths stated are the real capacities. A
        // zeroed `msghdr` is a valid value (null pointers, zero lengths) before the fields are set.
        let (received, source) = unsafe {
            socket2::SockAddr::try_init(|storage, length| {
                let mut header: libc::msghdr = mem::zeroed();
                header.msg_name = storage.cast();
                header.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                header.msg_iov = &raw mut iov;
                header.msg_iovlen = 1;
                header.msg_control = control.0.as_mut_ptr().cast();
                header.msg_controllen = CONTROL_LEN as _;
                let count = libc::recvmsg(descriptor, &raw mut header, 0);
                if count < 0 {
                    return Err(io::Error::last_os_error());
                }
                *length = header.msg_namelen;
                Ok((
                    count as usize,
                    header.msg_controllen as usize,
                    header.msg_flags,
                ))
            })
        }?;
        let (length, control_length, flags) = received;
        if flags & libc::MSG_CTRUNC != 0 {
            // The packet-info may be among what the kernel cut, so this reply goes out from the
            // routed source; say so instead of degrading without a trace (RFC 8489 §6.3).
            tracing::warn!(
                "ancillary data truncated on a wildcard-bound socket; the reply may leave from the routed source"
            );
        }
        let source = source.as_socket().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "datagram sender is not an IP address",
            )
        })?;
        let control_length = control_length.min(CONTROL_LEN);
        Ok(Received {
            length,
            source,
            local: decode_control(&mut control.0[..control_length]),
        })
    }

    /// One non-blocking `sendmsg` from the local address `local`.
    fn send(
        descriptor: RawFd,
        datagram: &[u8],
        peer: SocketAddr,
        local: LocalAddress,
    ) -> io::Result<usize> {
        let mut control = Control::new();
        let control_length = encode_control(&mut control, local);
        let name = socket2::SockAddr::from(peer);
        let mut iov = libc::iovec {
            iov_base: datagram.as_ptr().cast_mut().cast(),
            iov_len: datagram.len(),
        };
        // SAFETY: a zeroed `msghdr` is valid before its fields are set. `name`, `iov` (pointing at
        // `datagram`, which `sendmsg` only reads) and `control` outlive the call, and the lengths
        // stated are the real sizes.
        let count = unsafe {
            let mut header: libc::msghdr = mem::zeroed();
            header.msg_name = name.as_ptr().cast_mut().cast();
            header.msg_namelen = name.len();
            header.msg_iov = &raw mut iov;
            header.msg_iovlen = 1;
            header.msg_control = control.0.as_mut_ptr().cast();
            header.msg_controllen = control_length as _;
            libc::sendmsg(descriptor, &raw const header, 0)
        };
        if count < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(count as usize)
        }
    }

    /// Write the packet-info control message that makes `local` the source of a reply, returning the
    /// control length to send.
    fn encode_control(control: &mut Control, local: LocalAddress) -> usize {
        // SAFETY: `control` is a zeroed, 8-aligned buffer large enough for one message of either kind
        // (`CONTROL_LEN`), so `CMSG_FIRSTHDR` of a header over it is non-null and `CMSG_DATA` leaves
        // room for the payload. The payload is written unaligned-safely through `write_unaligned`.
        unsafe {
            let mut header: libc::msghdr = mem::zeroed();
            header.msg_control = control.0.as_mut_ptr().cast();
            header.msg_controllen = CONTROL_LEN as _;
            let message = libc::CMSG_FIRSTHDR(&raw const header);
            match local.ip {
                IpAddr::V4(address) => {
                    (*message).cmsg_level = libc::IPPROTO_IP;
                    (*message).cmsg_type = libc::IP_PKTINFO;
                    (*message).cmsg_len =
                        libc::CMSG_LEN(mem::size_of::<libc::in_pktinfo>() as u32) as _;
                    // `ipi_spec_dst` selects the source; the interface is left to routing.
                    let info = libc::in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: libc::in_addr {
                            s_addr: u32::from_ne_bytes(address.octets()),
                        },
                        ipi_addr: libc::in_addr { s_addr: 0 },
                    };
                    libc::CMSG_DATA(message)
                        .cast::<libc::in_pktinfo>()
                        .write_unaligned(info);
                    libc::CMSG_SPACE(mem::size_of::<libc::in_pktinfo>() as u32) as usize
                }
                IpAddr::V6(address) => {
                    (*message).cmsg_level = libc::IPPROTO_IPV6;
                    (*message).cmsg_type = libc::IPV6_PKTINFO;
                    (*message).cmsg_len =
                        libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as u32) as _;
                    let scoped = is_link_local(address);
                    let info = libc::in6_pktinfo {
                        ipi6_addr: libc::in6_addr {
                            s6_addr: address.octets(),
                        },
                        ipi6_ifindex: if scoped { local.interface } else { 0 },
                    };
                    libc::CMSG_DATA(message)
                        .cast::<libc::in6_pktinfo>()
                        .write_unaligned(info);
                    libc::CMSG_SPACE(mem::size_of::<libc::in6_pktinfo>() as u32) as usize
                }
            }
        }
    }

    /// `fe80::/10`: an address that means nothing without its interface.
    fn is_link_local(address: Ipv6Addr) -> bool {
        address.segments()[0] & 0xffc0 == 0xfe80
    }

    /// Find the packet-info message in a received control buffer and return the local address.
    fn decode_control(control: &mut [u8]) -> Option<LocalAddress> {
        // SAFETY: `control` is the kernel-written control area (or a test buffer built to the same
        // layout) and is 8-aligned at its start; the `msghdr` states its true length, so
        // `CMSG_FIRSTHDR` / `CMSG_NXTHDR` only visit headers inside it. A message is only read after
        // its own `cmsg_len` is checked to hold the whole payload.
        unsafe {
            let mut header: libc::msghdr = mem::zeroed();
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen = control.len() as _;
            let mut message = libc::CMSG_FIRSTHDR(&raw const header);
            while !message.is_null() {
                let level = (*message).cmsg_level;
                let kind = (*message).cmsg_type;
                let length = (*message).cmsg_len as usize;
                if level == libc::IPPROTO_IP
                    && kind == libc::IP_PKTINFO
                    && length >= libc::CMSG_LEN(mem::size_of::<libc::in_pktinfo>() as u32) as usize
                {
                    let info = libc::CMSG_DATA(message)
                        .cast::<libc::in_pktinfo>()
                        .read_unaligned();
                    // `ipi_addr` is the destination in the datagram's header: the address the peer
                    // sent to, which is the one a reply must come from.
                    return Some(LocalAddress {
                        ip: IpAddr::V4(Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes())),
                        interface: info.ipi_ifindex as u32,
                    });
                }
                if level == libc::IPPROTO_IPV6
                    && kind == libc::IPV6_PKTINFO
                    && length >= libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as u32) as usize
                {
                    let info = libc::CMSG_DATA(message)
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned();
                    return Some(LocalAddress {
                        ip: IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)),
                        interface: info.ipi6_ifindex,
                    });
                }
                message = libc::CMSG_NXTHDR(&raw const header, message);
            }
            None
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Offset of the payload inside a control message (the header, padded for alignment).
        fn data_offset() -> usize {
            // SAFETY: `CMSG_LEN` is a pure size computation.
            unsafe { libc::CMSG_LEN(0) as usize }
        }

        fn write_header(control: &mut Control, length: usize, level: i32, kind: i32) {
            let word = mem::size_of::<usize>();
            control.0[..word].copy_from_slice(&length.to_ne_bytes());
            control.0[word..word + 4].copy_from_slice(&level.to_ne_bytes());
            control.0[word + 4..word + 8].copy_from_slice(&kind.to_ne_bytes());
        }

        #[test]
        fn decodes_a_kernel_ipv4_message_from_known_bytes() {
            // `struct in_pktinfo`: ifindex 2, spec_dst 192.0.2.1, addr 192.0.2.7 (network order).
            let mut control = Control::new();
            let offset = data_offset();
            write_header(&mut control, offset + 12, 0, 8);
            control.0[offset..offset + 4].copy_from_slice(&2i32.to_ne_bytes());
            control.0[offset + 4..offset + 8].copy_from_slice(&[192, 0, 2, 1]);
            control.0[offset + 8..offset + 12].copy_from_slice(&[192, 0, 2, 7]);
            let local = decode_control(&mut control.0[..offset + 12]).expect("message");
            assert_eq!(local.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
            assert_eq!(local.interface, 2);
        }

        #[test]
        fn decodes_a_kernel_ipv6_message_from_known_bytes() {
            // `struct in6_pktinfo`: 2001:db8::9 then the interface index 3.
            let mut control = Control::new();
            let offset = data_offset();
            write_header(&mut control, offset + 20, 41, 50);
            let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
            control.0[offset..offset + 16].copy_from_slice(&address.octets());
            control.0[offset + 16..offset + 20].copy_from_slice(&3u32.to_ne_bytes());
            let local = decode_control(&mut control.0[..offset + 20]).expect("message");
            assert_eq!(local.ip, IpAddr::V6(address));
            assert_eq!(local.interface, 3);
        }

        #[test]
        fn skips_an_unrelated_message_before_the_packet_info() {
            let mut control = Control::new();
            let offset = data_offset();
            // An 4-byte TTL-like message (level 0, type 2), then the packet info after its padding.
            write_header(&mut control, offset + 4, 0, 2);
            let second = offset + 8;
            let word = mem::size_of::<usize>();
            control.0[second..second + word].copy_from_slice(&(offset + 12).to_ne_bytes());
            control.0[second + word..second + word + 4].copy_from_slice(&0i32.to_ne_bytes());
            control.0[second + word + 4..second + word + 8].copy_from_slice(&8i32.to_ne_bytes());
            let data = second + offset;
            control.0[data + 8..data + 12].copy_from_slice(&[192, 0, 2, 9]);
            let local = decode_control(&mut control.0[..second + offset + 12]).expect("message");
            assert_eq!(local.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
        }

        #[test]
        fn ignores_a_truncated_message_and_an_empty_buffer() {
            let mut control = Control::new();
            let offset = data_offset();
            write_header(&mut control, offset + 4, 0, 8); // too short to hold an in_pktinfo
            assert_eq!(decode_control(&mut control.0[..offset + 4]), None);
            assert_eq!(decode_control(&mut control.0[..0]), None);
        }

        #[test]
        fn encodes_the_ipv4_source_into_ipi_spec_dst() {
            let mut control = Control::new();
            let local = LocalAddress {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)),
                interface: 9,
            };
            let length = encode_control(&mut control, local);
            let offset = data_offset();
            let word = mem::size_of::<usize>();
            assert_eq!(
                usize::from_ne_bytes(control.0[..word].try_into().expect("word")),
                offset + 12
            );
            assert_eq!(
                &control.0[word..word + 4],
                &0i32.to_ne_bytes(),
                "level IPPROTO_IP"
            );
            assert_eq!(
                &control.0[word + 4..word + 8],
                &8i32.to_ne_bytes(),
                "type IP_PKTINFO"
            );
            assert_eq!(
                &control.0[offset..offset + 4],
                &0i32.to_ne_bytes(),
                "interface left to routing"
            );
            assert_eq!(
                &control.0[offset + 4..offset + 8],
                &[192, 0, 2, 5],
                "ipi_spec_dst"
            );
            assert_eq!(
                &control.0[offset + 8..offset + 12],
                &[0, 0, 0, 0],
                "ipi_addr"
            );
            assert!(length >= offset + 12);
        }

        #[test]
        fn encodes_the_ipv6_source_and_scopes_only_a_link_local_address() {
            let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
            let mut control = Control::new();
            let _ = encode_control(
                &mut control,
                LocalAddress {
                    ip: IpAddr::V6(global),
                    interface: 4,
                },
            );
            let offset = data_offset();
            let word = mem::size_of::<usize>();
            assert_eq!(
                &control.0[word..word + 4],
                &41i32.to_ne_bytes(),
                "level IPPROTO_IPV6"
            );
            assert_eq!(
                &control.0[word + 4..word + 8],
                &50i32.to_ne_bytes(),
                "type IPV6_PKTINFO"
            );
            assert_eq!(&control.0[offset..offset + 16], &global.octets());
            assert_eq!(
                &control.0[offset + 16..offset + 20],
                &0u32.to_ne_bytes(),
                "global: unscoped"
            );

            let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 5);
            let mut control = Control::new();
            let _ = encode_control(
                &mut control,
                LocalAddress {
                    ip: IpAddr::V6(link_local),
                    interface: 4,
                },
            );
            assert_eq!(
                &control.0[offset + 16..offset + 20],
                &4u32.to_ne_bytes(),
                "link-local: scoped"
            );
        }

        #[test]
        fn encode_then_decode_returns_the_address_for_both_families() {
            for ip in [
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            ] {
                let mut control = Control::new();
                let length = encode_control(&mut control, LocalAddress { ip, interface: 0 });
                // The kernel reports the destination in `ipi_addr`, the sender sets `ipi_spec_dst`;
                // for the IPv4 round trip compare through the matching field.
                if ip.is_ipv4() {
                    let offset = data_offset();
                    let spec = control.0[offset + 4..offset + 8].to_vec();
                    control.0[offset + 8..offset + 12].copy_from_slice(&spec);
                }
                let decoded = decode_control(&mut control.0[..length]).expect("message");
                assert_eq!(decoded.ip, ip);
            }
        }

        #[test]
        fn enable_leaves_a_specifically_bound_socket_alone() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let bound = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
                assert!(!enable(&bound).expect("enable"));
                let wildcard = UdpSocket::bind("0.0.0.0:0").await.expect("bind");
                assert!(enable(&wildcard).expect("enable"));
            });
        }

        #[tokio::test]
        async fn replies_come_from_the_address_the_request_reached() {
            let server = UdpSocket::bind("0.0.0.0:0").await.expect("bind");
            assert!(enable(&server).expect("enable"));
            let port = server.local_addr().expect("addr").port();
            let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            let second = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), port);
            client.send_to(b"ping", second).await.expect("send");

            let mut buffer = [0u8; 64];
            let received = recv_from(&server, &mut buffer).await.expect("recv");
            assert_eq!(&buffer[..received.length], b"ping");
            assert_eq!(received.source, client.local_addr().expect("addr"));
            let local = received.local.expect("destination reported");
            assert_eq!(local.ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));

            send_from(&server, b"pong", received.source, received.local)
                .await
                .expect("reply");
            let (length, from) = client.recv_from(&mut buffer).await.expect("recv reply");
            assert_eq!(&buffer[..length], b"pong");
            assert_eq!(from, second);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use std::net::SocketAddr;

    use tokio::net::UdpSocket;

    use super::{LocalAddress, Received};

    pub(super) fn enable(_socket: &UdpSocket) -> io::Result<bool> {
        Ok(false)
    }

    pub(super) async fn recv_from(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<Received> {
        let (length, source) = socket.recv_from(buffer).await?;
        Ok(Received {
            length,
            source,
            local: None,
        })
    }

    pub(super) async fn send_from(
        socket: &UdpSocket,
        datagram: &[u8],
        peer: SocketAddr,
        _local: Option<LocalAddress>,
    ) -> io::Result<usize> {
        socket.send_to(datagram, peer).await
    }
}
