//! One soak call, start to finish: set it up through the engine's control surface, drive real media
//! through it for the hold time, tear it down, and report what happened.
//!
//! Each shape is the sequence of control commands a PBX controller would send for that topology
//! (the same `Command`s the engine's own tests and the daemon's control front-ends use), followed by
//! a media phase in which every synthetic phone sends codec frames and decodes whatever the engine
//! hands back. Nothing here reaches into engine internals: a call that the engine does not carry
//! media through shows up as a silent leg, and a call it does not tear down shows up in the
//! registry check after the drain.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
use siphon_rtp_engine::sdp::{self, MediaInfo};
use siphon_rtp_engine::{ClientId, Engine};
use siphon_rtp_proto::{CmdResult, Command, ConferenceDtmf, ConferenceRole, ProfileFlags};
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};

use super::peer::{Fault, Peer, PeerCounters};
use super::shape::Shape;
use super::summaries::SummaryLog;

/// The control client the soak presents to the engine.
const CLIENT: ClientId = ClientId(1);

/// Packetisation interval of every phone. 20 ms is the G.711 / AMR-WB / Opus default frame.
pub const PTIME: Duration = Duration::from_millis(20);

/// Ticks the phones keep draining after the last send, so frames still in the engine's jitter buffer
/// or a socket queue arrive before the call is judged and torn down.
const LINGER_TICKS: u32 = 15;

/// How long a DTLS handshake may take before the call is a failed setup.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(5);

/// How long the engine gets to answer a read of its own counters before that is a failure.
const ENGINE_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// A leg is silent when it received fewer than one frame in this many of the frames it sent. A
/// healthy leg receives nearly all of them; a dead or half-dead one receives none, so the bar sits
/// far below healthy and far above dead, and the loss criterion does the precise accounting.
const SILENCE_RATIO: u64 = 4;

/// First call number of the canary round, far from the soak's own so ids never collide. A deliberate
/// fault is not armed for the canary: it is the clock-starting check that the shapes work, and the
/// fault is there to prove the *soak's* verdict goes red.
pub const CANARY_INDEX_BASE: u64 = 1 << 40;

/// Everything a call needs that outlives it.
pub struct CallEnvironment {
    /// The engine under test.
    pub engine: Arc<Engine<UdpLoopbackDatapath>>,
    /// One certificate shared by every DTLS caller: generating a key pair per call would measure
    /// the soak's own cost, and the engine pins the fingerprint per call regardless.
    pub certificate: DtlsCertificate,
    /// Seats in a conference room.
    pub conference_seats: usize,
    /// A deliberate fault, to prove the criteria bite.
    pub fault: Option<Fault>,
    /// The engine's own end-of-call accounting, filed off its event stream.
    pub summaries: Arc<SummaryLog>,
}

/// What the engine itself counted for a call: datagrams it dropped before numbering its egress
/// stream, which no phone can see as a gap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EngineCounters {
    /// Ingress frames a media actor's decoder rejected.
    pub decode_errors: u64,
    /// Ingress packets a media actor refused for an audio payload type its decoder does not take.
    pub payload_refusals: u64,
    /// Datagrams the datapath counted as dropped on the call's legs (the call summary's
    /// `packets_dropped`: source gate, latch, authentication).
    pub datagrams_dropped: u64,
}

impl EngineCounters {
    /// Everything the engine refused or failed to decode.
    #[must_use]
    pub fn refusals(&self) -> u64 {
        self.decode_errors + self.payload_refusals + self.datagrams_dropped
    }
}

/// What reached the far phone of a two-party call, measured by the phones alone: independent of the
/// engine's regenerated sequence numbers, so a frame the engine silently dropped shows here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EndToEnd {
    /// Frames the phones sent.
    pub sent: u64,
    /// Of those, frames that arrived at the other phone, per direction capped at what was sent.
    pub received: u64,
}

impl EndToEnd {
    /// Compare the two phones of a call: each direction's arrivals against the other side's sends.
    #[must_use]
    pub fn of(caller: &PeerCounters, callee: &PeerCounters) -> Self {
        Self {
            sent: caller.sent + callee.sent,
            received: callee.received.min(caller.sent) + caller.received.min(callee.sent),
        }
    }
}

/// What one call did.
#[derive(Debug, Clone, Default)]
pub struct CallReport {
    /// Summed counters of every phone in the call.
    pub counters: PeerCounters,
    /// What the engine counted for the call itself.
    pub engine: EngineCounters,
    /// What got through end to end (two-party calls; zero for a conference).
    pub delivery: EndToEnd,
    /// Why setup failed, when it did. A call that failed to set up carries no media counters.
    pub setup_failure: Option<String>,
    /// Why teardown failed, when it did.
    pub teardown_failure: Option<String>,
    /// Legs that were set up but never carried media back.
    pub silent_legs: Vec<String>,
}

impl CallReport {
    fn setup_failed(reason: String) -> Self {
        Self {
            setup_failure: Some(reason),
            ..Self::default()
        }
    }

    /// Whether the call is clean on every count the soak asserts per call.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.setup_failure.is_none()
            && self.teardown_failure.is_none()
            && self.silent_legs.is_empty()
            && self.counters.failed_frames == 0
            && self.engine.refusals() == 0
    }
}

/// Thin wrapper over the engine's control entry point that turns an error reply into a `Result`.
struct Control<'a> {
    engine: &'a Engine<UdpLoopbackDatapath>,
}

impl Control<'_> {
    async fn send(&self, verb: &'static str, command: Command) -> Result<CmdResult, String> {
        match self.engine.handle(CLIENT, command).await {
            CmdResult::Error { reason } => Err(format!("{verb}: {reason}")),
            ok @ CmdResult::Ok { .. } => Ok(ok),
            other => Err(format!("{verb}: unexpected reply {other:?}")),
        }
    }

    async fn offer(
        &self,
        call_id: &str,
        sdp: String,
        profile: ProfileFlags,
    ) -> Result<MediaInfo, String> {
        let reply = self
            .send(
                "offer",
                Command::Offer {
                    call_id: call_id.to_owned(),
                    from_tag: "tag-a".into(),
                    sdp,
                    profile,
                    association: None,
                },
            )
            .await?;
        reply_media("offer", &reply)
    }

    async fn answer(&self, call_id: &str, sdp: String) -> Result<MediaInfo, String> {
        let reply = self
            .send(
                "answer",
                Command::Answer {
                    call_id: call_id.to_owned(),
                    from_tag: "tag-a".into(),
                    to_tag: "tag-b".into(),
                    sdp,
                    profile: ProfileFlags::default(),
                    association: None,
                },
            )
            .await?;
        reply_media("answer", &reply)
    }

    async fn delete(&self, call_id: &str) -> Result<(), String> {
        self.send(
            "delete",
            Command::Delete {
                call_id: call_id.to_owned(),
                from_tag: "tag-a".into(),
                to_tag: None,
            },
        )
        .await
        .map(|_| ())
    }
}

/// The media description in a successful control reply.
fn reply_media(verb: &str, reply: &CmdResult) -> Result<MediaInfo, String> {
    match reply {
        CmdResult::Ok {
            sdp: Some(text), ..
        } => sdp::parse(text).map_err(|error| format!("{verb}: unreadable SDP: {error}")),
        _ => Err(format!("{verb}: the reply carried no SDP")),
    }
}

/// An audio SDP for a phone at `address`, offering `payload_types` under `transport`, with `extra`
/// attribute lines (each already CRLF-terminated) appended.
fn audio_sdp(address: SocketAddr, transport: &str, codecs: &[(u8, &str)], extra: &str) -> String {
    let payload_types = codecs
        .iter()
        .map(|(payload_type, _)| payload_type.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let rtpmaps: String = codecs
        .iter()
        .map(|(payload_type, rtpmap)| format!("a=rtpmap:{payload_type} {rtpmap}\r\n"))
        .collect();
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} {transport} {payload_types}\r\n{rtpmaps}{extra}",
        ip = address.ip(),
        port = address.port(),
    )
}

/// A fresh SDES key line with tag 1 (RFC 4568 §6.1).
fn fresh_key() -> Result<CryptoAttribute, String> {
    CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80)
        .map_err(|error| format!("generate SDES key: {error}"))
}

/// The key the engine advertised in `media`, which the engine encrypts toward the receiver with.
fn engine_key(media: &MediaInfo) -> Result<CryptoAttribute, String> {
    media
        .crypto
        .first()
        .copied()
        .ok_or_else(|| "the engine advertised no a=crypto".to_owned())
}

/// How many frames fit in `hold`.
fn frames_in(hold: Duration) -> u32 {
    (hold.as_millis() / PTIME.as_millis()).clamp(1, u128::from(u32::MAX)) as u32
}

/// Drive every phone for `frames` ticks: each tick every phone sends one frame and takes whatever has
/// arrived. One task paces all of a call's phones, so a call costs one timer, not one per socket.
async fn drive(peers: &mut [Peer], frames: u32) {
    let mut ticker = tokio::time::interval(PTIME);
    // A tick missed under load is skipped, not replayed in a burst: a backlog of catch-up frames
    // would measure the soak's own stall as engine loss.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    for _ in 0..frames {
        ticker.tick().await;
        for peer in peers.iter_mut() {
            peer.send_frame().await;
        }
        for peer in peers.iter_mut() {
            peer.drain();
        }
    }
}

/// Keep taking arrivals for [`LINGER_TICKS`] after the senders have stopped.
async fn linger(peers: &mut [Peer]) {
    let mut ticker = tokio::time::interval(PTIME);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    for _ in 0..LINGER_TICKS {
        ticker.tick().await;
        for peer in peers.iter_mut() {
            peer.drain();
        }
    }
}

/// Fold phones into a report: counters, plus every leg that sent frames and got (almost) nothing
/// back. `labels` names the legs for the failure message.
fn judge(peers: &[Peer], labels: &[String], report: &mut CallReport) {
    for (peer, label) in peers.iter().zip(labels) {
        let counters = peer.counters();
        report.counters.add(&counters);
        if counters.sent > 0 && counters.received * SILENCE_RATIO < counters.sent {
            report.silent_legs.push(format!(
                "{label} received {} of {} frames",
                counters.received, counters.sent
            ));
        }
    }
}

/// Run one call of `shape` to completion.
pub async fn run_call(
    environment: &CallEnvironment,
    shape: Shape,
    index: u64,
    hold: Duration,
) -> CallReport {
    let control = Control {
        engine: &environment.engine,
    };
    let fault = environment.fault.filter(|_| index < CANARY_INDEX_BASE);
    if fault == Some(Fault::PanicAtCall { call: index }) {
        panic!("injected fault: call {index} panics");
    }
    let call_id = format!("soak-{shape}-{index}");
    let ssrc = (index as u32).wrapping_mul(16).wrapping_add(0x1000_0000);
    if shape == Shape::Conference {
        return run_conference(&control, environment, &call_id, ssrc, hold).await;
    }

    let setup = match shape {
        Shape::Relay => setup_relay(&control, &call_id, index, ssrc).await,
        Shape::TranscodeOpus => setup_transcode(&control, &call_id, Target::Opus, ssrc).await,
        Shape::TranscodeAmrWb => setup_transcode(&control, &call_id, Target::AmrWb, ssrc).await,
        Shape::TranscodeEvs => setup_transcode(&control, &call_id, Target::Evs, ssrc).await,
        Shape::SdesTranscrypt => setup_sdes(&control, &call_id, true, ssrc).await,
        Shape::SdesToPlain => setup_sdes(&control, &call_id, false, ssrc).await,
        Shape::DtlsToPlain => setup_dtls(&control, &call_id, &environment.certificate, ssrc).await,
        Shape::Conference => Err("unreachable".to_owned()),
    };
    let mut peers = match setup {
        Ok(mut peers) => {
            if let Some(fault @ Fault::CorruptOpusFrames { .. }) = fault {
                for peer in &mut peers {
                    peer.inject(fault);
                }
            }
            peers
        }
        Err(reason) => {
            // The engine may have taken the offer before refusing the answer; do not leave that
            // half-built call behind to be misread as a leak.
            let _ = control.delete(&call_id).await;
            return CallReport::setup_failed(reason);
        }
    };

    drive(&mut peers, frames_in(hold)).await;
    linger(&mut peers).await;

    let mut report = CallReport::default();
    judge(
        &peers,
        &["caller".to_owned(), "callee".to_owned()],
        &mut report,
    );
    if let [caller, callee] = &peers[..] {
        report.delivery = EndToEnd::of(&caller.counters(), &callee.counters());
    }
    // The media actor's own counters, read while it is still alive: a frame it cannot decode is
    // dropped before it numbers its egress stream, so the far phone sees no gap.
    if let Some(quality) = environment
        .engine
        .media()
        .final_quality(&call_id, ENGINE_READ_TIMEOUT)
        .await
    {
        report.engine.decode_errors = quality.a_to_b.decode_errors + quality.b_to_a.decode_errors;
        report.engine.payload_refusals =
            quality.a_to_b.payload_refusals + quality.b_to_a.payload_refusals;
    }
    report.teardown_failure = control.delete(&call_id).await.err();
    if report.teardown_failure.is_none() {
        // The summary is pushed inside the delete, so it is normally already waiting.
        match environment
            .summaries
            .wait_for(&call_id, ENGINE_READ_TIMEOUT)
            .await
        {
            Some(dropped) => report.engine.datagrams_dropped = dropped,
            None => {
                report.teardown_failure =
                    Some("the engine emitted no call summary for the ended call".to_owned());
            }
        }
    }
    report
}

/// Plain relay in G.711: PCMU on odd calls, PCMA on even ones.
async fn setup_relay(
    control: &Control<'_>,
    call_id: &str,
    index: u64,
    ssrc: u32,
) -> Result<Vec<Peer>, String> {
    let (payload_type, rtpmap, name) = if index % 2 == 1 {
        (0u8, "PCMU/8000", "PCMU")
    } else {
        (8u8, "PCMA/8000", "PCMA")
    };
    let spec = CodecSpec::new(payload_type, name, 8000, 1, 20);
    let mut caller = bind(&spec, ssrc).await?;
    let mut callee = bind(&spec, ssrc + 1).await?;

    let offered = control
        .offer(
            call_id,
            audio_sdp(caller.address(), "RTP/AVP", &[(payload_type, rtpmap)], ""),
            ProfileFlags::default(),
        )
        .await?;
    let answered = control
        .answer(
            call_id,
            audio_sdp(callee.address(), "RTP/AVP", &[(payload_type, rtpmap)], ""),
        )
        .await?;
    // The offer's reply carries the engine's callee-facing port, the answer's the caller-facing one.
    caller.aim_at(answered.remote_rtp);
    callee.aim_at(offered.remote_rtp);
    Ok(vec![caller, callee])
}

/// The far codec of a transcode call.
#[derive(Clone, Copy)]
enum Target {
    Opus,
    AmrWb,
    Evs,
}

/// What the callee of the EVS transcode answers: VoLTE-like rates, wideband, and no DTX so that every
/// frame a phone sends is a packet the other end receives and counts.
const EVS_ANSWER_FMTP: &str = "br=5.9-24.4;bw=nb-wb;dtx=0";

/// G.711 caller, transcoded to `target` toward the callee: the engine adds the codec to its offer
/// (`codec-transcode-X`), the callee answers it, and the call is promoted to the userspace pipeline.
async fn setup_transcode(
    control: &Control<'_>,
    call_id: &str,
    target: Target,
    ssrc: u32,
) -> Result<Vec<Peer>, String> {
    let g711 = CodecSpec::new(0, "PCMU", 8000, 1, 20);
    let mut caller = bind(&g711, ssrc).await?;
    let (flag, wanted) = match target {
        Target::Opus => ("codec-transcode-opus", "opus"),
        Target::AmrWb => ("codec-transcode-AMR-WB", "AMR-WB"),
        Target::Evs => ("codec-transcode-EVS", "EVS"),
    };
    let offered = control
        .offer(
            call_id,
            audio_sdp(caller.address(), "RTP/AVP", &[(0, "PCMU/8000")], ""),
            ProfileFlags {
                flags: vec![flag.to_owned()],
                ..ProfileFlags::default()
            },
        )
        .await?;

    // Answer with the codec the engine put in its offer, in the form it offered it.
    let map = offered
        .rtpmaps
        .iter()
        .filter(|map| map.encoding_name.eq_ignore_ascii_case(wanted))
        .find(|map| match target {
            Target::AmrWb => offered.amr_fmtp.iter().any(|(payload_type, fmtp)| {
                *payload_type == map.payload_type && fmtp.params.octet_aligned()
            }),
            Target::Opus | Target::Evs => true,
        })
        .or_else(|| {
            offered
                .rtpmaps
                .iter()
                .find(|map| map.encoding_name.eq_ignore_ascii_case(wanted))
        })
        .ok_or_else(|| format!("the engine's offer carried no {wanted}"))?;
    let payload_type = map.payload_type;

    let (mut callee_spec, rtpmap, fmtp) = match target {
        Target::Opus => (
            CodecSpec::new(payload_type, "opus", 48_000, 2, 20),
            "opus/48000/2".to_owned(),
            String::new(),
        ),
        Target::AmrWb => {
            let fmtp_entry = offered
                .amr_fmtp
                .iter()
                .find(|(offered_type, _)| *offered_type == payload_type)
                .map(|(_, fmtp)| fmtp);
            let aligned = fmtp_entry.is_some_and(|fmtp| fmtp.params.octet_aligned());
            let spec = CodecSpec::new(payload_type, "AMR-WB", 16_000, 1, 20)
                .with_amr_params(fmtp_entry.map(|fmtp| fmtp.params))
                .with_allowed_modes(
                    fmtp_entry
                        .map(|fmtp| fmtp.mode_set.clone())
                        .unwrap_or_default(),
                );
            let line = if aligned {
                format!("a=fmtp:{payload_type} octet-align=1\r\n")
            } else {
                String::new()
            };
            (spec, "AMR-WB/16000".to_owned(), line)
        }
        Target::Evs => {
            let params = siphon_rtp_codec::evs_fmtp::EvsParams::parse(EVS_ANSWER_FMTP)
                .map_err(|error| error.to_string())?;
            (
                CodecSpec::new(payload_type, "EVS", 16_000, 1, 20).with_evs_params(Some(params)),
                "EVS/16000".to_owned(),
                format!("a=fmtp:{payload_type} {EVS_ANSWER_FMTP}\r\n"),
            )
        }
    };
    callee_spec.ptime_ms = 20;
    let mut callee = bind(&callee_spec, ssrc + 1).await?;
    let answered = control
        .answer(
            call_id,
            audio_sdp(
                callee.address(),
                "RTP/AVP",
                &[(payload_type, &rtpmap)],
                &fmtp,
            ),
        )
        .await?;
    caller.aim_at(answered.remote_rtp);
    callee.aim_at(offered.remote_rtp);
    Ok(vec![caller, callee])
}

/// SDES-SRTP caller (RFC 4568), toward an SDES callee (`callee_secure`: the crypto bridge re-keys
/// between two unrelated key pairs) or a plain one (the bridge terminates SRTP on one side).
async fn setup_sdes(
    control: &Control<'_>,
    call_id: &str,
    callee_secure: bool,
    ssrc: u32,
) -> Result<Vec<Peer>, String> {
    let spec = CodecSpec::new(0, "PCMU", 8000, 1, 20);
    let mut caller = bind(&spec, ssrc).await?;
    let mut callee = bind(&spec, ssrc + 1).await?;
    let caller_key = fresh_key()?;

    let offered = control
        .offer(
            call_id,
            audio_sdp(
                caller.address(),
                "RTP/SAVP",
                &[(0, "PCMU/8000")],
                &format!("a=rtcp-mux\r\na={}\r\n", caller_key.to_attribute_value()),
            ),
            ProfileFlags {
                transport_protocol: Some(if callee_secure { "RTP/SAVP" } else { "RTP/AVP" }.into()),
                ..ProfileFlags::default()
            },
        )
        .await?;

    let callee_key = fresh_key()?;
    let callee_sdp = if callee_secure {
        // RFC 5761 §5.1.1: an answerer multiplexes RTCP only if it was offered.
        let mux = if offered.rtcp_mux {
            "a=rtcp-mux\r\n"
        } else {
            ""
        };
        audio_sdp(
            callee.address(),
            "RTP/SAVP",
            &[(0, "PCMU/8000")],
            &format!("{mux}a={}\r\n", callee_key.to_attribute_value()),
        )
    } else {
        audio_sdp(callee.address(), "RTP/AVP", &[(0, "PCMU/8000")], "")
    };
    let answered = control.answer(call_id, callee_sdp).await?;

    // Each phone's leg: it seals under its own key and opens under the one the engine advertised
    // toward it, so neither side ever holds the other's key (RFC 3711 §3.1).
    caller.secure_with(SecureLeg::new(&caller_key.key, &engine_key(&answered)?.key));
    if callee_secure {
        callee.secure_with(SecureLeg::new(&callee_key.key, &engine_key(&offered)?.key));
    }
    caller.aim_at(answered.remote_rtp);
    callee.aim_at(offered.remote_rtp);
    Ok(vec![caller, callee])
}

/// DTLS-SRTP caller (RFC 5764) toward a plain callee. The caller offers `a=setup:active`, so the
/// engine waits as the DTLS server; the phone runs a real handshake against it and keys its leg from
/// the exported secrets.
async fn setup_dtls(
    control: &Control<'_>,
    call_id: &str,
    certificate: &DtlsCertificate,
    ssrc: u32,
) -> Result<Vec<Peer>, String> {
    let spec = CodecSpec::new(0, "PCMU", 8000, 1, 20);
    let mut caller = bind(&spec, ssrc).await?;
    let mut callee = bind(&spec, ssrc + 1).await?;
    let fingerprint = certificate.fingerprint();
    let extra = format!(
        "a=rtcp-mux\r\na=setup:active\r\na=fingerprint:{} {}\r\n",
        fingerprint.hash_function,
        fingerprint
            .bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    );

    let offered = control
        .offer(
            call_id,
            audio_sdp(
                caller.address(),
                "UDP/TLS/RTP/SAVPF",
                &[(0, "PCMU/8000")],
                &extra,
            ),
            ProfileFlags {
                transport_protocol: Some("RTP/AVP".into()),
                ..ProfileFlags::default()
            },
        )
        .await?;
    let answered = control
        .answer(
            call_id,
            audio_sdp(callee.address(), "RTP/AVP", &[(0, "PCMU/8000")], ""),
        )
        .await?;

    let engine_fingerprint = answered
        .fingerprint
        .as_ref()
        .ok_or_else(|| "the engine advertised no a=fingerprint".to_owned())?;
    let expected = Fingerprint::new(
        engine_fingerprint.hash_function.clone(),
        engine_fingerprint.bytes.clone(),
    );
    caller.aim_at(answered.remote_rtp);
    let leg = handshake(&mut caller, certificate, expected).await?;
    caller.secure_with(leg);
    callee.aim_at(offered.remote_rtp);
    Ok(vec![caller, callee])
}

/// Run the DTLS client handshake from the caller's media socket to the address it is aimed at, and
/// return the leg its exported keys give. Real records over a real socket: the engine's DTLS server
/// is on the other end, so the handshake only completes if the engine answered with the fingerprint
/// it will actually present.
async fn handshake(
    caller: &mut Peer,
    certificate: &DtlsCertificate,
    expected: Fingerprint,
) -> Result<SecureLeg, String> {
    let engine = caller.destination();
    let mut session = DtlsSession::new(
        certificate,
        DtlsRole::Client,
        expected,
        Duration::from_millis(200),
    )
    .map_err(|error| format!("dtls session: {error}"))?;
    session
        .start(std::time::Instant::now())
        .map_err(|error| format!("dtls start: {error}"))?;
    flush(&mut session, caller, engine).await?;

    let deadline = std::time::Instant::now() + HANDSHAKE_DEADLINE;
    let mut buffer = [0u8; 2048];
    while !session.is_keyed() {
        let now = std::time::Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            return Err("dtls handshake timed out".to_owned());
        };
        let wait = session.poll_timeout().map_or(remaining, |at| {
            at.saturating_duration_since(now).min(remaining)
        });
        match tokio::time::timeout(wait, caller.socket().recv_from(&mut buffer)).await {
            Ok(Ok((length, _source))) => {
                session
                    .handle_datagram(std::time::Instant::now(), &buffer[..length])
                    .map_err(|error| format!("dtls record: {error}"))?;
            }
            Ok(Err(error)) => return Err(format!("dtls receive: {error}")),
            Err(_elapsed) => session
                .handle_timeout(std::time::Instant::now())
                .map_err(|error| format!("dtls timer: {error}"))?,
        }
        flush(&mut session, caller, engine).await?;
    }
    session
        .keying()
        .map(|keying| keying.to_secure_leg())
        .ok_or_else(|| "dtls handshake finished without keying".to_owned())
}

/// Send every record the session has queued.
async fn flush(
    session: &mut DtlsSession,
    caller: &mut Peer,
    engine: SocketAddr,
) -> Result<(), String> {
    while let Some(record) = session.poll_transmit() {
        caller
            .socket()
            .send_to(&record, engine)
            .await
            .map_err(|error| format!("dtls send: {error}"))?;
    }
    Ok(())
}

/// A conference room: `seats` plain phones join, hold, then one leaves and a replacement joins (a
/// seat churning inside a live room, the case that exercises the mixer's membership changes), hold
/// again, and all leave. The last leave ends the room actor.
async fn run_conference(
    control: &Control<'_>,
    environment: &CallEnvironment,
    room: &str,
    ssrc: u32,
    hold: Duration,
) -> CallReport {
    let spec = CodecSpec::new(0, "PCMU", 8000, 1, 20);
    let seats = environment.conference_seats.max(2);
    let mut peers: Vec<Peer> = Vec::with_capacity(seats);
    let mut tags: Vec<String> = Vec::with_capacity(seats);
    let mut joined: Vec<String> = Vec::new();
    let mut report = CallReport::default();

    for seat in 0..seats {
        let tag = format!("seat-{seat}");
        match join_seat(control, room, &tag, &spec, ssrc + seat as u32).await {
            Ok(peer) => {
                peers.push(peer);
                joined.push(tag.clone());
                tags.push(tag);
            }
            Err(reason) => {
                leave_all(control, room, &joined).await;
                return CallReport::setup_failed(reason);
            }
        }
    }

    let half = frames_in(hold / 2);
    drive(&mut peers, half).await;

    // Seat 0 leaves and a newcomer takes its place while the others keep talking.
    let leaver_tag = tags.remove(0);
    let leaver = peers.remove(0);
    if let Err(reason) = leave_seat(control, room, &leaver_tag).await {
        report.teardown_failure = Some(reason);
    }
    joined.retain(|tag| tag != &leaver_tag);
    let leaver_label = vec![format!("{leaver_tag} (left mid-call)")];
    judge(std::slice::from_ref(&leaver), &leaver_label, &mut report);
    drop(leaver);

    let newcomer_tag = format!("seat-{seats}");
    match join_seat(control, room, &newcomer_tag, &spec, ssrc + seats as u32).await {
        Ok(peer) => {
            peers.push(peer);
            joined.push(newcomer_tag.clone());
            tags.push(newcomer_tag);
        }
        Err(reason) => {
            leave_all(control, room, &joined).await;
            report.setup_failure = Some(reason);
            return report;
        }
    }

    drive(&mut peers, half).await;
    linger(&mut peers).await;
    judge(&peers, &tags, &mut report);

    for tag in &joined {
        if let Err(reason) = leave_seat(control, room, tag).await {
            report.teardown_failure.get_or_insert(reason);
        }
    }
    report
}

/// Join one plain seat and aim its phone at the engine address the join returned.
async fn join_seat(
    control: &Control<'_>,
    room: &str,
    tag: &str,
    spec: &CodecSpec,
    ssrc: u32,
) -> Result<Peer, String> {
    let mut peer = bind(spec, ssrc).await?;
    let reply = control
        .send(
            "conference_join",
            Command::ConferenceJoin {
                conference_id: room.to_owned(),
                from_tag: tag.to_owned(),
                sdp: audio_sdp(peer.address(), "RTP/AVP", &[(0, "PCMU/8000")], ""),
                role: ConferenceRole::Talker,
                profile: ProfileFlags::default(),
                dtmf: ConferenceDtmf::Events,
            },
        )
        .await?;
    let media = reply_media("conference_join", &reply)?;
    peer.aim_at(media.remote_rtp);
    Ok(peer)
}

async fn leave_seat(control: &Control<'_>, room: &str, tag: &str) -> Result<(), String> {
    control
        .send(
            "conference_leave",
            Command::ConferenceLeave {
                conference_id: room.to_owned(),
                from_tag: tag.to_owned(),
            },
        )
        .await
        .map(|_| ())
}

/// Best-effort removal of every seat, for the error path.
async fn leave_all(control: &Control<'_>, room: &str, tags: &[String]) {
    for tag in tags {
        let _ = leave_seat(control, room, tag).await;
    }
}

async fn bind(spec: &CodecSpec, ssrc: u32) -> Result<Peer, String> {
    Peer::bind(spec, ssrc)
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address() -> SocketAddr {
        "127.0.0.1:40000".parse().expect("address")
    }

    #[test]
    fn the_audio_sdp_names_the_address_codecs_and_extras() {
        let text = audio_sdp(
            address(),
            "RTP/SAVP",
            &[(0, "PCMU/8000"), (8, "PCMA/8000")],
            "a=rtcp-mux\r\n",
        );
        assert!(text.contains("c=IN IP4 127.0.0.1\r\n"));
        assert!(text.contains("m=audio 40000 RTP/SAVP 0 8\r\n"));
        assert!(text.contains("a=rtpmap:0 PCMU/8000\r\n"));
        assert!(text.contains("a=rtpmap:8 PCMA/8000\r\n"));
        assert!(text.ends_with("a=rtcp-mux\r\n"), "RFC 4566 §5: CRLF lines");
    }

    #[test]
    fn the_audio_sdp_round_trips_through_the_engines_parser() {
        let text = audio_sdp(address(), "RTP/AVP", &[(0, "PCMU/8000")], "");
        let media = sdp::parse(&text).expect("parse");
        assert_eq!(media.remote_rtp, address());
        assert_eq!(media.payload_types, vec![0]);
        assert!(!media.secure);
    }

    #[test]
    fn a_secure_sdp_carries_a_key_the_parser_reads_back() {
        let key = fresh_key().expect("key");
        let text = audio_sdp(
            address(),
            "RTP/SAVP",
            &[(0, "PCMU/8000")],
            &format!("a={}\r\n", key.to_attribute_value()),
        );
        let media = sdp::parse(&text).expect("parse");
        assert!(media.secure);
        assert_eq!(engine_key(&media).expect("key").key, key.key);
    }

    #[test]
    fn a_missing_key_is_an_error_not_a_panic() {
        let media =
            sdp::parse(&audio_sdp(address(), "RTP/AVP", &[(0, "PCMU/8000")], "")).expect("parse");
        assert!(engine_key(&media).is_err());
    }

    #[test]
    fn a_reply_without_sdp_is_refused() {
        let reply = CmdResult::Ok {
            sdp: None,
            duration_ms: None,
            play_id: None,
            recording_id: None,
            to_tag: None,
            stats: None,
            streams: Vec::new(),
            video_declined: None,
            stream_id: None,
            fax_id: None,
            fax: None,
        };
        assert!(reply_media("offer", &reply).is_err());
        assert!(reply_media(
            "offer",
            &CmdResult::Error {
                reason: "no".into()
            }
        )
        .is_err());
    }

    #[test]
    fn the_hold_converts_to_whole_frames_with_a_floor_of_one() {
        assert_eq!(frames_in(Duration::from_secs(1)), 50);
        assert_eq!(frames_in(Duration::from_millis(100)), 5);
        assert_eq!(frames_in(Duration::ZERO), 1);
    }

    #[test]
    fn end_to_end_compares_each_direction_against_the_other_sides_sends() {
        let caller = PeerCounters {
            sent: 100,
            received: 95,
            ..PeerCounters::default()
        };
        let callee = PeerCounters {
            sent: 100,
            received: 80,
            ..PeerCounters::default()
        };
        let delivery = EndToEnd::of(&caller, &callee);
        assert_eq!(delivery.sent, 200);
        assert_eq!(delivery.received, 80 + 95);
    }

    #[test]
    fn a_direction_cannot_deliver_more_than_was_sent() {
        let caller = PeerCounters {
            sent: 10,
            received: 500,
            ..PeerCounters::default()
        };
        let callee = PeerCounters {
            sent: 10,
            received: 500,
            ..PeerCounters::default()
        };
        assert_eq!(EndToEnd::of(&caller, &callee).received, 20);
    }

    #[test]
    fn engine_refusals_sum_every_engine_side_counter() {
        let counters = EngineCounters {
            decode_errors: 1,
            payload_refusals: 2,
            datagrams_dropped: 4,
        };
        assert_eq!(counters.refusals(), 7);
        assert_eq!(EngineCounters::default().refusals(), 0);
    }

    #[test]
    fn a_failed_frame_or_an_engine_refusal_makes_a_call_unclean() {
        let mut frames = CallReport::default();
        frames.counters.failed_frames = 1;
        assert!(
            !frames.is_clean(),
            "a failed frame on a call that otherwise worked"
        );
        let mut refused = CallReport::default();
        refused.engine.decode_errors = 1;
        assert!(!refused.is_clean());
    }

    #[test]
    fn a_report_with_any_failure_is_not_clean() {
        assert!(CallReport::default().is_clean());
        assert!(!CallReport::setup_failed("x".into()).is_clean());
        let torn = CallReport {
            teardown_failure: Some("y".into()),
            ..CallReport::default()
        };
        assert!(!torn.is_clean());
        let silent = CallReport {
            silent_legs: vec!["leg".into()],
            ..CallReport::default()
        };
        assert!(!silent.is_clean());
    }

    #[tokio::test]
    async fn a_silent_leg_is_one_that_sent_and_got_almost_nothing_back() {
        let spec = CodecSpec::new(0, "PCMU", 8000, 1, 20);
        let mut lonely = Peer::bind(&spec, 1).await.expect("peer");
        // Aim at a socket nobody reads from: frames go out, nothing comes back.
        let void = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        lonely.aim_at(void.local_addr().expect("addr"));
        for _ in 0..8 {
            lonely.send_frame().await;
        }
        let mut report = CallReport::default();
        judge(&[lonely], &["leg".to_owned()], &mut report);
        assert_eq!(report.silent_legs.len(), 1, "{:?}", report.silent_legs);
        assert_eq!(report.counters.sent, 8);
    }

    #[tokio::test]
    async fn a_peer_that_never_sent_is_not_called_silent() {
        let spec = CodecSpec::new(0, "PCMU", 8000, 1, 20);
        let idle = Peer::bind(&spec, 1).await.expect("peer");
        let mut report = CallReport::default();
        judge(&[idle], &["leg".to_owned()], &mut report);
        assert!(report.silent_legs.is_empty());
    }
}
