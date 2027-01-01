//! A WebRTC-shaped caller (`UDP/TLS/RTP/SAVPF`, `actpass`) the engine answers: the engine is the DTLS
//! client and the caller the server. Driven through the real handshake a step at a time, so a test
//! can hold the caller's final flight back (the engine is then certainly unkeyed) or wait until the
//! engine is keyed before it sends media.

#![allow(
    dead_code,
    clippy::expect_used,
    reason = "test harness: a panic reports failure, and each test binary uses a subset"
)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
use siphon_rtp_srtp::leg::SecureLeg;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::x3_mdf::SHORT;

pub struct DtlsCaller {
    pub socket: Arc<UdpSocket>,
    pub toward_engine: SocketAddr,
    session: DtlsSession,
}

impl DtlsCaller {
    /// Bind the caller, hand its offer to `answer` (which takes the SDP to the engine and returns
    /// the engine's address and answer SDP), and set up the session against the answer's
    /// fingerprint. No DTLS record is sent yet.
    pub async fn answered<F, Fut>(answer: F) -> Self
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = (SocketAddr, String)>,
    {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind caller"));
        let caller = socket.local_addr().expect("caller addr");
        let certificate = DtlsCertificate::generate().expect("caller cert");
        let fingerprint = certificate.fingerprint();
        let hex = fingerprint
            .bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let (toward_engine, answer_sdp) = answer(format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\n\
             a=rtcp-mux\r\na=sendrecv\r\na=setup:actpass\r\na=fingerprint:{hash} {hex}\r\n",
            ip = caller.ip(),
            port = caller.port(),
            hash = fingerprint.hash_function,
        ))
        .await;
        let engine_fingerprint = siphon_rtp_engine::sdp::parse(&answer_sdp)
            .expect("answer")
            .fingerprint
            .expect("the engine's fingerprint");
        let session = DtlsSession::new(
            &certificate,
            DtlsRole::Server,
            Fingerprint::new(
                engine_fingerprint.hash_function.clone(),
                engine_fingerprint.bytes.clone(),
            ),
            Duration::from_millis(200),
        )
        .expect("caller session");
        Self {
            socket,
            toward_engine,
            session,
        }
    }

    /// Run the handshake until this side is keyed, and hand back its final flight **unsent**. The
    /// caller is the DTLS server, so it is keyed on the engine's Finished, one flight before the
    /// engine can be: until these records reach it, the engine holds no key.
    pub async fn keyed_holding_final_flight(&mut self) -> Vec<bytes::Bytes> {
        let mut buffer = [0u8; 2048];
        let deadline = std::time::Instant::now() + SHORT;
        while std::time::Instant::now() < deadline && !self.session.is_keyed() {
            let now = std::time::Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            let wait = self.session.poll_timeout().map_or(remaining, |at| {
                at.saturating_duration_since(now).min(remaining)
            });
            match timeout(wait, self.socket.recv_from(&mut buffer)).await {
                Ok(Ok((length, _))) => {
                    self.session
                        .handle_datagram(std::time::Instant::now(), &buffer[..length])
                        .expect("the caller accepts the record");
                }
                _ => self
                    .session
                    .handle_timeout(std::time::Instant::now())
                    .expect("caller timer"),
            }
            let flight: Vec<_> = std::iter::from_fn(|| self.session.poll_transmit()).collect();
            if self.session.is_keyed() {
                return flight;
            }
            for record in flight {
                self.send(&record).await;
            }
        }
        panic!("the DTLS handshake did not complete within {SHORT:?}");
    }

    /// The whole handshake, final flight sent.
    pub async fn complete_handshake(&mut self) {
        for record in self.keyed_holding_final_flight().await {
            self.send(&record).await;
        }
    }

    pub fn leg(&self) -> SecureLeg {
        self.session
            .keying()
            .map(|keying| keying.to_secure_leg())
            .expect("the DTLS handshake completed")
    }

    pub async fn send(&self, datagram: &[u8]) {
        self.socket
            .send_to(datagram, self.toward_engine)
            .await
            .expect("caller send");
    }

    /// Wait until the engine is keyed too: an SRTP packet from it that this side can unprotect
    /// proves the engine holds its egress key, and no more: on a takeover leg the key is installed
    /// before the leg is marked keyed, so a packet can be sealed in between and the ingress flag
    /// follows a moment later. It needs the engine to send something: a leg
    /// that is silent until told to play has to be told first. Meanwhile the handshake is kept
    /// answering, so a lost final flight is sent again when the engine retransmits its own (RFC 6347
    /// §4.2.4).
    pub async fn await_engine_keyed(&mut self, leg: &mut SecureLeg) {
        let mut buffer = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + SHORT;
        loop {
            let Ok(Ok((length, _))) =
                tokio::time::timeout_at(deadline, self.socket.recv_from(&mut buffer)).await
            else {
                panic!("the engine sent no SRTP this caller can unprotect within {SHORT:?}");
            };
            let datagram = &buffer[..length];
            // RFC 7983: 20..=63 is DTLS, 128..=191 RTP/RTCP.
            if datagram
                .first()
                .is_some_and(|first| (20..=63).contains(first))
            {
                let _ = self
                    .session
                    .handle_datagram(std::time::Instant::now(), datagram);
                while let Some(record) = self.session.poll_transmit() {
                    self.send(&record).await;
                }
                continue;
            }
            let mut clear = Vec::new();
            if leg.unprotect(datagram, &mut clear).is_ok() {
                return;
            }
        }
    }
}
