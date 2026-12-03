//! Transport listeners — the TURN front doors that feed the allocation actor.
//!
//! Three listeners, one job: turn an inbound message into a [`Message::Client`] and write the
//! actor's replies back out the transport. They share the [`ClientTransport`] reply abstraction, and
//! the two stream transports (TCP per RFC 6062, TLS via rustls) share [`handle_stream_connection`]
//! and [`turn::stream_frame_len`] — so the framing and relay logic are identical and tested once.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use siphon_rtp_datapath::pktinfo::{self, Received};
use siphon_rtp_stun::turn;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::manager::Message;
use crate::metrics::RefusalReason;
use crate::proxy_protocol::{self, ProxyHeader, ProxyNetworks};
use crate::TurnMetrics;
use crate::{ClientTransport, FiveTuple, TransportProtocol};

/// Receive buffer: TURN datagrams (STUN messages, ChannelData) sit well under the MTU.
const MAX_DATAGRAM: usize = 2048;

/// Serve TURN over UDP on `socket` until it errors. Every UDP client shares this one socket; the
/// allocation actor keys their state on the source 5-tuple and replies via the same socket.
pub(crate) async fn serve_udp(
    client_tx: flume::Sender<Message>,
    socket: UdpSocket,
) -> std::io::Result<()> {
    // RFC 8489 §6.3: a response is sent from the transport address the request was received on. A
    // wildcard-bound socket would otherwise answer from whatever source the routing table prefers,
    // which the client discards when it differs from the address it asked.
    pktinfo::enable(&socket)?;
    let socket = Arc::new(socket);
    let server = socket.local_addr()?;
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    loop {
        let Received {
            length: len,
            source: client,
            local,
        } = pktinfo::recv_from(&socket, &mut buffer).await?;
        let message = Message::Client {
            five_tuple: FiveTuple {
                client,
                server,
                transport: TransportProtocol::Udp,
                connection: 0,
            },
            transport: ClientTransport::Udp {
                socket: socket.clone(),
                peer: client,
                local,
            },
            datagram: Bytes::copy_from_slice(&buffer[..len]),
        };
        if client_tx.send_async(message).await.is_err() {
            return Ok(()); // the actor is gone
        }
    }
}

/// Hands every stream connection a number no other connection has had (see
/// [`FiveTuple::connection`]). Starts at 1: UDP is 0.
static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

/// First and longest pause after a failed `accept`.
const ACCEPT_BACKOFF_START: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// What a stream listener needs besides its socket: the allocation mailbox, the networks whose
/// connections open with a PROXY protocol header, the counters to record a refusal on, and the
/// bound on connections waiting for that header.
#[derive(Clone)]
pub(crate) struct StreamContext {
    pub(crate) client_tx: flume::Sender<Message>,
    pub(crate) proxy_networks: Arc<ProxyNetworks>,
    pub(crate) metrics: Arc<TurnMetrics>,
    pub(crate) pending_headers: Arc<Semaphore>,
}

/// Where a connection's client and server are, as far as the server can tell.
struct Endpoints {
    client: SocketAddr,
    server: SocketAddr,
}

impl StreamContext {
    /// The endpoints of a connection accepted from `real` on `local`, or `None` once it has been
    /// refused.
    ///
    /// A connection from a trusted proxy must open with a PROXY protocol header, read before
    /// anything else (before the TLS handshake on `turns:`, as the proxy writes it); the source it
    /// carries is the client's, and is the one the allocation 5-tuple, the nonce binding, every
    /// per-client limit, the logs and the metrics use, and its destination is the server address of
    /// the 5-tuple. From any other source nothing is looked for, so a header sent there is just
    /// bytes that fail the TURN framing (RFC 8656 §3.1 / RFC 6062: STUN message or ChannelData) and
    /// can never choose the address the client is accounted under.
    ///
    /// Waiting for the header costs a socket and a task, so only
    /// [`TurnConfig::max_pending_proxy_headers`](crate::TurnConfig) connections may do it at once;
    /// one more is closed at once and counted.
    async fn endpoints<S>(
        &self,
        stream: &mut S,
        real: SocketAddr,
        local: SocketAddr,
        transport: TransportProtocol,
    ) -> Option<Endpoints>
    where
        S: AsyncRead + Unpin,
    {
        if !self.proxy_networks.contains(real.ip()) {
            return Some(Endpoints {
                client: real,
                server: local,
            });
        }
        let Ok(_permit) = self.pending_headers.clone().try_acquire_owned() else {
            self.metrics.refused(RefusalReason::ProxyProtocol);
            tracing::warn!(
                proxy = %real,
                transport = transport.label(),
                reason = "proxy_protocol",
                "TURN connection from a trusted proxy refused: too many connections are waiting \
                 for their PROXY protocol header"
            );
            return None;
        };
        match proxy_protocol::read_header(stream).await {
            // LOCAL (a health check): the real addresses, as the specification says; a connection
            // that then sends no STUN message closes without effect.
            Ok(ProxyHeader::Local) => Some(Endpoints {
                client: real,
                server: local,
            }),
            Ok(ProxyHeader::Proxy {
                source,
                destination,
            }) => Some(Endpoints {
                client: source,
                server: destination,
            }),
            Err(error) => {
                self.metrics.refused(RefusalReason::ProxyProtocol);
                tracing::info!(
                    proxy = %real,
                    transport = transport.label(),
                    reason = "proxy_protocol",
                    detail = %error,
                    "TURN connection from a trusted proxy refused: no valid PROXY protocol header"
                );
                None
            }
        }
    }
}

/// A listener that hands out connections, so the accept loop can be exercised with a fault
/// injected.
trait Accept {
    async fn accept_connection(&self) -> std::io::Result<(TcpStream, SocketAddr)>;
}

impl Accept for TcpListener {
    async fn accept_connection(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        self.accept().await
    }
}

/// The next connection, however many `accept` calls fail first. Running out of file descriptors
/// (EMFILE, ENFILE), a connection reset before it was accepted and the like are conditions of the
/// moment, not of the listener: ending the loop on one would take the TURN listener down for good,
/// and a trusted proxy that holds sockets open can cause exactly that. So the failure is logged and
/// the loop waits (50 ms, doubling to 1 s) before trying again.
async fn accept_resilient<A: Accept>(listener: &A) -> (TcpStream, SocketAddr) {
    let mut pause = ACCEPT_BACKOFF_START;
    loop {
        match listener.accept_connection().await {
            Ok(accepted) => return accepted,
            Err(error) => {
                tracing::warn!(%error, retry_in = ?pause, "TURN accept failed; the listener keeps running");
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(ACCEPT_BACKOFF_MAX);
            }
        }
    }
}

/// Serve TURN over TCP (RFC 6062 client↔server framing). Never returns for an accept failure.
pub(crate) async fn serve_tcp(
    context: StreamContext,
    listener: TcpListener,
) -> std::io::Result<()> {
    loop {
        let (mut stream, real) = accept_resilient(&listener).await;
        let Ok(local) = stream.local_addr() else {
            continue; // the peer is already gone
        };
        let _ = stream.set_nodelay(true);
        let context = context.clone();
        tokio::spawn(async move {
            let Some(endpoints) = context
                .endpoints(&mut stream, real, local, TransportProtocol::Tcp)
                .await
            else {
                return;
            };
            handle_stream_connection(context.client_tx, stream, endpoints, TransportProtocol::Tcp)
                .await;
        });
    }
}

/// Serve TURN over TLS (`turns:`). Each accepted TCP connection completes a rustls handshake
/// before the same stream framing as TCP runs over the encrypted stream. A PROXY protocol header,
/// when the source is a trusted proxy, comes before the handshake. Never returns for an accept
/// failure.
pub(crate) async fn serve_tls(
    context: StreamContext,
    listener: TcpListener,
    acceptor: TlsAcceptor,
) -> std::io::Result<()> {
    loop {
        let (mut stream, real) = accept_resilient(&listener).await;
        let Ok(local) = stream.local_addr() else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let context = context.clone();
        tokio::spawn(async move {
            let Some(endpoints) = context
                .endpoints(&mut stream, real, local, TransportProtocol::Tls)
                .await
            else {
                return;
            };
            let client = endpoints.client;
            match acceptor.accept(stream).await {
                Ok(tls) => {
                    handle_stream_connection(
                        context.client_tx,
                        tls,
                        endpoints,
                        TransportProtocol::Tls,
                    )
                    .await;
                }
                Err(error) => tracing::debug!(%client, %error, "TURN TLS handshake failed"),
            }
        });
    }
}

/// Drive one stream (TCP or TLS) connection: frame inbound messages to the actor and write its
/// replies out a per-connection writer task (never holding the write half across the read loop).
/// The connection is its own transport ([`FiveTuple::connection`]); its allocation, like before,
/// lives out its lifetime.
async fn handle_stream_connection<S>(
    client_tx: flume::Sender<Message>,
    stream: S,
    endpoints: Endpoints,
    transport_protocol: TransportProtocol,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let client = endpoints.client;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (writer_tx, writer_rx) = flume::bounded::<Bytes>(256);
    let writer_task = tokio::spawn(async move {
        while let Ok(bytes) = writer_rx.recv_async().await {
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });
    let transport = ClientTransport::Stream { writer: writer_tx };
    let five_tuple = FiveTuple {
        client: endpoints.client,
        server: endpoints.server,
        transport: transport_protocol,
        connection: NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed),
    };

    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    'connection: loop {
        loop {
            match turn::stream_frame_len(&buffer) {
                turn::StreamFrame::Ready(len) => {
                    let datagram = Bytes::copy_from_slice(&buffer[..len]);
                    buffer.drain(..len);
                    let message = Message::Client {
                        five_tuple,
                        transport: transport.clone(),
                        datagram,
                    };
                    if client_tx.send_async(message).await.is_err() {
                        break 'connection; // actor gone
                    }
                }
                turn::StreamFrame::Need => break,
                turn::StreamFrame::Invalid => {
                    tracing::debug!(%client, "TURN stream framing desync; closing");
                    break 'connection;
                }
            }
        }
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
    }
    writer_task.abort();
    // RFC 8656 §5: the 5-tuple identifies the allocation and a TCP 5-tuple cannot recur, so tell
    // the actor to free it rather than hold its quota slots until the lifetime runs out. Awaited
    // (not try_send): a dropped notice would leak the slot. A closed mailbox means the actor is
    // gone and has already freed everything.
    let _ = client_tx
        .send_async(Message::ConnectionClosed { five_tuple })
        .await;
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// A listener whose first `failures` accepts fail the way a process out of descriptors does.
    struct Flaky {
        listener: TcpListener,
        failures: Cell<u32>,
    }

    impl Accept for Flaky {
        async fn accept_connection(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
            if self.failures.get() > 0 {
                self.failures.set(self.failures.get() - 1);
                // EMFILE: too many open files.
                return Err(std::io::Error::from_raw_os_error(24));
            }
            self.listener.accept().await
        }
    }

    #[tokio::test]
    async fn an_accept_error_does_not_end_the_accept_loop() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let flaky = Flaky {
            listener,
            failures: Cell::new(3),
        };
        let client = tokio::spawn(async move { TcpStream::connect(address).await });
        let (_stream, from) = accept_resilient(&flaky).await;
        assert_eq!(
            flaky.failures.get(),
            0,
            "all three failures were ridden out"
        );
        assert_eq!(from, client.await.unwrap().unwrap().local_addr().unwrap());
    }
}
