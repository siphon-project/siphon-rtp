//! SIPREC / monitor subscriptions (RFC 7866): offer a call's legs to a send-only subscriber.

use super::LegBind;
use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::{AddressFamily, Datapath, Endpoint};
use siphon_rtp_proto::{CmdResult, ProfileFlags};
use std::net::{IpAddr, SocketAddr};

use crate::media_pipeline::{MediaControl, RawTee};
use crate::sdp;

use super::{error_result, ok_empty, unknown_call, ClientId, Engine, PipelineKind};

/// A SIPREC / monitor media subscription (RFC 7866): one or more source legs' **raw ingress RTP** is
/// tee'd byte-for-byte toward a send-only subscriber (a Session Recording Server, SRS). Unlike a
/// re-encode fork, the raw tee carries each leg's negotiated codec verbatim — so it works on a plain
/// G.711 relay and on a codec the engine has no encoder for (AMR-WB), with no transcode.
///
/// Each tapped leg is its own recorded stream with its own `m=` line and its own send-only endpoint
/// (RFC 7866 §7.1.1, RFC 7865): the recorder tells the participants apart by stream, not by SSRC.
/// `subscribe_request` allocates one endpoint per leg and records the subscription as *pending* (no
/// SRS address, no installed tee) — media cannot flow until `subscribe_answer` brings the SRS's
/// addresses. The subscriber is **send-only** (engine → SRS): the engine never opens a
/// Forward/Redirect flow on any subscriber endpoint, so it accepts no inbound media (RTPBleed has no
/// surface here — §4).
pub(super) struct Subscription {
    /// The subscription identity returned to the controller as the UAS to-tag.
    subscription_id: String,
    /// One entry per `from_tag`, in `from_tags` order, which is the order of the offered `m=` lines.
    pub(super) legs: Vec<SubscriptionLeg>,
    /// The per-stream SRS addresses the subscription was answered with (`None` for a declined
    /// stream); `None` while pending. Kept so a repeated answer can be told from a different one.
    answered: Option<Vec<Option<SocketAddr>>>,
}

/// One recorded stream of a [`Subscription`]: a source leg, the endpoint its tee leaves from, and
/// where the SRS wants it.
pub(super) struct SubscriptionLeg {
    /// Which source leg is tee'd (`true` ⇒ leg A, `false` ⇒ leg B), mirroring
    /// [`crate::media_pipeline::MediaControl::AddRawTee`]'s `source_a`.
    pub(super) source_a: bool,
    /// The engine endpoint this leg's tee'd RTP is transmitted from (send-only toward the SRS).
    pub(super) endpoint: Endpoint,
    /// The SRS's RTP address for this stream, learned from `subscribe_answer`. `None` while pending,
    /// and for a stream the SRS declined (port 0, RFC 3264 §6): that leg is not tee'd.
    pub(super) srs_rtp: Option<SocketAddr>,
    /// The leg is not part of the call any more: a two-party host's join released it. Nothing is
    /// tee'd on this stream from then on; its endpoint is freed with the subscription.
    pub(super) source_gone: bool,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// SIPREC / monitor `subscribe_request` (RFC 7866): the engine **offers** one or more source
    /// legs' media to a send-only subscriber (a Session Recording Server, SRS). It resolves the source
    /// legs from `from_tags`, allocates **one subscriber endpoint per tag**, and returns one offer
    /// with one `m=` line per tag, in `from_tags` order, each advertising that leg's negotiated codec
    /// in its `a=rtpmap` (RFC 4566 §6) with `a=sendonly` (RFC 3264 §5.1). RFC 7866 §7.1.1 / RFC 7865:
    /// every recorded participant is its own stream. A *pending* subscription is recorded; no media
    /// flows until `subscribe_answer` brings the SRS's addresses.
    ///
    /// The tee copies the source leg's **original ingress RTP byte-for-byte** — its negotiated codec,
    /// no re-encode — so it works on **any** call: a plain G.711 relay, a transcoding call, and a
    /// codec the engine cannot encode (AMR-WB). A plain passthrough relay (the in-kernel `Forward`
    /// fast path) is **promoted** to userspace here so the tee has somewhere to attach; a secure
    /// (SRTP-bridge) or WS-bridge call cannot be tee'd yet and is rejected.
    pub(super) async fn subscribe_request(
        &self,
        client: ClientId,
        call_id: &str,
        from_tags: &[String],
        sdp: Option<&str>,
        _profile: &ProfileFlags,
    ) -> CmdResult {
        // The controller offers media to the SRS — it sends no SDP on the request. (An SDP-bearing
        // request, i.e. the SRS offering to the engine, is a follow-up; reject it clearly for now.)
        if sdp.is_some() {
            return error_result(
                "subscribe_request",
                &"SDP-offer-from-subscriber is not supported (the engine offers; send sdp: null)",
            );
        }
        // Held from before the call is read to after the subscription is recorded: a call a join
        // owns is refused, and a join that arrives meanwhile is busy, whether or not this promotes.
        // A joined call holds the join's claim already (the dispatcher took it): the subscription is
        // recorded on the call and its raw tees go to the relay that carries the leg.
        let _join_hold = match self.carried_verb_guard(call_id) {
            Ok(hold) => hold,
            Err(reason) => {
                return if self.owned_call(client, call_id, |_| ()).is_none() {
                    unknown_call(call_id)
                } else {
                    error_result("subscribe_request", &reason)
                };
            }
        };
        // Snapshot the leg identity/codecs/pipeline under the ownership guard (A3 — docs §5).
        let Some((call_to, near_codec, far_codec, pipeline, family, collapsed_to)) = self
            .owned_call(client, call_id, |call| {
                (
                    call.to_tag.clone(),
                    call.near_codec.clone(),
                    call.far_codec.clone(),
                    call.pipeline,
                    // The subscriber endpoints bind the call's address family (RFC 4566 §5.7), so a
                    // v6 call's SIPREC tee is offered to the SRS on v6 endpoints (`c=IN IP6`).
                    AddressFamily::of(call.near.rtp.local_addr.ip()),
                    // A host a join left with one leg: that leg's tag is the only one it answers to.
                    call.collapsed_kept_is_caller
                        .is_some()
                        .then(|| call.from_tag.clone()),
                )
            })
        else {
            return unknown_call(call_id);
        };
        // A crypto-bridge leg (SDES or DTLS-SRTP, facing either party) or a WS-bridge leg cannot be
        // raw-tee'd: the on-the-wire bytes are encrypted / off to a WS server, not the leg's clear
        // negotiated codec, and a bridge has no media actor for the fork to attach to. Reject clearly
        // rather than answer ok for a subscription that would never carry a packet.
        if pipeline.is_crypto_bridge() || pipeline == PipelineKind::Ws {
            return error_result(
                "subscribe_request",
                &"SIPREC on a secure (SRTP) or WebSocket-bridged call is not supported yet",
            );
        }

        // A tag naming the leg a join released is not a tag of this call: unknown tags read as leg A
        // below, which would copy the kept leg's media under the released leg's name.
        if let Some(kept_tag) = &collapsed_to {
            if from_tags.iter().any(|tag| tag != kept_tag) {
                return error_result(
                    "subscribe_request",
                    &"the named leg is not on this call (a join released it)",
                );
            }
        }
        // Resolve each named leg to a tap selector (`true` ⇒ leg A, `false` ⇒ leg B), one per tag
        // and in order: the order is the order of the offered `m=` lines, which the SRS answers
        // positionally (RFC 3264 §6). An empty `from_tags` defaults to leg A. The call's to_tag
        // names leg B; anything else (the from_tag, or unknown) names leg A.
        let sources: Vec<bool> = if from_tags.is_empty() {
            vec![true]
        } else {
            from_tags
                .iter()
                .map(|tag| !matches!(call_to.as_deref(), Some(to_tag) if to_tag == tag))
                .collect()
        };

        // Each stream advertises its own leg's negotiated codec.
        let mut codecs = Vec::with_capacity(sources.len());
        for source_a in &sources {
            let codec = if *source_a { &near_codec } else { &far_codec };
            let Some(codec) = codec.clone() else {
                return error_result(
                    "subscribe_request",
                    &"the source leg has no negotiated codec to advertise",
                );
            };
            codecs.push(codec);
        }

        // Promote a plain passthrough relay to userspace so the tee has an actor to attach to.
        // Idempotent across subscriptions on the same call: a second subscribe finds it already a
        // media call and skips. On a call that already runs in the media slow path (transcode/record)
        // this is a no-op.
        if pipeline == PipelineKind::Passthrough && !self.media.is_media_call(call_id) {
            if let Err(reason) = self.promote_passthrough(call_id).await {
                return error_result("subscribe_request: promote relay", &reason);
            }
        }

        #[cfg(test)]
        self.join_pause.at(super::join_leg::JoinPoint::InHold).await;
        // Allocate one send-only subscriber endpoint per stream in the call's address family (all
        // or nothing). SIPREC has no per-leg `direction`, so the legs use the default interface — its
        // bind IP and its advertised (public) address, which the SRS must be able to reach.
        let (bind, advertised_override) =
            Self::leg_binding(self.interfaces.default_interface(), family);
        let endpoints = match self
            .alloc_endpoints(
                sources.len(),
                family,
                LegBind::new(bind, advertised_override),
            )
            .await
        {
            Ok(endpoints) => endpoints,
            Err(reason) => return error_result("subscribe_request", &reason),
        };
        let advertised = advertised_override
            .or_else(|| endpoints.first().map(|endpoint| endpoint.local_addr.ip()))
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

        // The subscription id (returned as the UAS to-tag) names this subscription for answer/teardown.
        let subscription_id = subscription_tag();
        let streams: Vec<(u16, &CodecSpec)> = endpoints
            .iter()
            .map(|endpoint| endpoint.local_addr.port())
            .zip(codecs.iter())
            .collect();
        let offer = subscriber_offer_sdp(advertised, &streams);

        let legs = sources
            .into_iter()
            .zip(endpoints)
            .map(|(source_a, endpoint)| SubscriptionLeg {
                source_a,
                endpoint,
                srs_rtp: None,
                source_gone: false,
            })
            .collect();
        self.subscriptions
            .entry(call_id.to_string())
            .or_default()
            .push(Subscription {
                subscription_id: subscription_id.clone(),
                legs,
                answered: None,
            });

        CmdResult::Ok {
            sdp: Some(offer),
            duration_ms: None,
            play_id: None,
            recording_id: None,
            to_tag: Some(subscription_id),
            stats: None,
            streams: Vec::new(),
            video_declined: None,
            stream_id: None,
            fax_id: None,
            fax: None,
        }
    }

    /// SIPREC `subscribe_answer` (RFC 7866): the SRS's answer brings one RTP address per stream. It
    /// must carry as many `m=` lines as the offer, in the same order (RFC 3264 §6); `m=` i is where
    /// leg i goes. Install a raw-RTP tee for each accepted leg on the call's [`MediaCall`], copying
    /// the leg's original ingress RTP byte-for-byte out *its own* subscriber endpoint toward *its*
    /// SRS address. A port-0 `m=` is a declined stream (RFC 3264 §6): that leg is not tee'd. A count
    /// mismatch is an error and installs nothing. The subscriber is send-only — the engine installs no
    /// inbound flow on any subscriber endpoint, so no RTPBleed surface exists
    /// (docs/security-and-nat.md §4).
    ///
    /// Idempotent: the same answer again is a no-op; a different one is refused.
    pub(super) async fn subscribe_answer(
        &self,
        client: ClientId,
        call_id: &str,
        _from_tag: &str,
        to_tag: &str,
        sdp: &str,
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        let addresses = match srs_stream_addresses(sdp) {
            Ok(addresses) => addresses,
            Err(reason) => return error_result("subscribe_answer: parse SRS SDP", &reason),
        };

        // Locate the subscription named by `to_tag` and read its legs.
        let planned: Vec<(bool, Endpoint, Option<SocketAddr>)> = {
            let Some(subscriptions) = self.subscriptions.get(call_id) else {
                return error_result("subscribe_answer", &"no subscription for this call");
            };
            let Some(subscription) = subscriptions
                .iter()
                .find(|subscription| subscription.subscription_id == to_tag)
            else {
                return error_result(
                    "subscribe_answer",
                    &format!("unknown subscription {to_tag}"),
                );
            };
            if let Some(answered) = &subscription.answered {
                // A repeated answer (a retransmitted ACK, a controller retry) is not an error.
                if *answered == addresses {
                    return ok_empty();
                }
                return error_result(
                    "subscribe_answer",
                    &"subscription is already answered with a different SDP",
                );
            }
            if addresses.len() != subscription.legs.len() {
                return error_result(
                    "subscribe_answer",
                    &format!(
                        "the answer has {} m= lines but the offer had {} (RFC 3264 §6)",
                        addresses.len(),
                        subscription.legs.len()
                    ),
                );
            }
            subscription
                .legs
                .iter()
                .zip(&addresses)
                // A stream of a leg a join released has nothing to tee, as a declined one has not.
                .map(|(leg, address)| {
                    (
                        leg.source_a,
                        leg.endpoint,
                        address.filter(|_| !leg.source_gone),
                    )
                })
                .collect()
        };

        // Install a raw tee per accepted leg on the running media actor (no encoder — the leg's
        // original ingress RTP is copied byte-for-byte toward the SRS, RFC 7866 §6). If the actor is
        // gone (call torn down between the ownership check and here), undo what was installed, free
        // the endpoints and report it.
        let mut installed = Vec::with_capacity(planned.len());
        let mut actor_gone = false;
        for (source_a, endpoint, address) in &planned {
            let Some(srs_dst) = address else { continue };
            let tee = RawTee {
                subscriber_endpoint: endpoint.id,
                srs_dst: *srs_dst,
            };
            if self.media.control(
                call_id,
                MediaControl::AddRawTee {
                    source_a: *source_a,
                    tee,
                },
            ) {
                installed.push((*source_a, endpoint.id));
            } else {
                actor_gone = true;
                break;
            }
        }
        if actor_gone {
            for (source_a, subscriber_endpoint) in installed {
                self.media.control(
                    call_id,
                    MediaControl::RemoveRawTee {
                        source_a,
                        subscriber_endpoint,
                    },
                );
            }
            for (_, endpoint, _) in &planned {
                self.release_endpoint(endpoint.id).await;
            }
            // The endpoints are gone, so the record must go too: a retry against it would tee out of
            // freed endpoints and report success while nothing reaches the recorder.
            if let Some(mut subscriptions) = self.subscriptions.get_mut(call_id) {
                subscriptions.retain(|subscription| subscription.subscription_id != to_tag);
            }
            self.subscriptions
                .remove_if(call_id, |_, subscriptions| subscriptions.is_empty());
            return error_result("subscribe_answer", &"media call is no longer active");
        }

        // Record the now-active subscription (the SRS addresses) for unsubscribe / teardown.
        if let Some(mut subscriptions) = self.subscriptions.get_mut(call_id) {
            if let Some(subscription) = subscriptions
                .iter_mut()
                .find(|subscription| subscription.subscription_id == to_tag)
            {
                for (leg, address) in subscription.legs.iter_mut().zip(&addresses) {
                    leg.srs_rtp = *address;
                }
                subscription.answered = Some(addresses);
            }
        }
        ok_empty()
    }

    /// SIPREC `unsubscribe` (RFC 7866): detach every leg's raw tee from the media actor,
    /// free every subscriber endpoint, drop the subscription record, and — if this was the last
    /// subscription on a promoted passthrough relay — demote the call back to the in-kernel `Forward`
    /// fast path. Only the owning client may.
    pub(super) async fn unsubscribe(
        &self,
        client: ClientId,
        call_id: &str,
        _from_tag: &str,
        to_tag: &str,
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        // Remove the named subscription from the call's list.
        let removed = {
            let Some(mut subscriptions) = self.subscriptions.get_mut(call_id) else {
                return error_result("unsubscribe", &"no subscription for this call");
            };
            let Some(position) = subscriptions
                .iter()
                .position(|subscription| subscription.subscription_id == to_tag)
            else {
                return error_result("unsubscribe", &format!("unknown subscription {to_tag}"));
            };
            subscriptions.remove(position)
        };
        self.subscriptions
            .remove_if(call_id, |_, list| list.is_empty());
        self.detach_subscription(call_id, removed).await;
        // Once no subscription (or other hold — recording, DTMF block) remains on a relay we promoted,
        // demote it back to the in-kernel Forward fast path (the relay leg keeps flowing throughout).
        self.demote_if_idle(call_id).await;
        ok_empty()
    }

    /// Tear one subscription down: remove every leg's raw tee (if the actor is still alive) and free
    /// every subscriber endpoint. Shared by `unsubscribe` and call teardown. (No drain task to abort —
    /// the raw tee emits through the actor's own send path.)
    async fn detach_subscription(&self, call_id: &str, subscription: Subscription) {
        for leg in &subscription.legs {
            self.media.control(
                call_id,
                MediaControl::RemoveRawTee {
                    source_a: leg.source_a,
                    subscriber_endpoint: leg.endpoint.id,
                },
            );
            self.release_endpoint(leg.endpoint.id).await;
        }
    }

    /// Free every subscription on a call (delete / reap / half-built teardown). Detaches each tee and
    /// frees its subscriber endpoint. (No demotion here — the whole call, including any promoted relay
    /// actor, is being torn down by the caller.)
    pub(super) async fn drop_subscriptions(&self, call_id: &str) {
        if let Some((_, subscriptions)) = self.subscriptions.remove(call_id) {
            for subscription in subscriptions {
                self.detach_subscription(call_id, subscription).await;
            }
        }
    }
}

/// A fresh subscription identity, returned to the controller as the SIPREC UAS to-tag and used to
/// name the subscription on answer / unsubscribe. Random hex from the CSPRNG (a stable fallback when
/// it is unavailable — never panics), prefixed so it is recognisable in logs.
pub(super) fn subscription_tag() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return "sub-00000000".to_string();
    }
    format!("sub-{}", hex_lower(&bytes))
}

/// Lowercase-hex encode a byte slice (no external dependency; used for the subscription tag).
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Build the SIPREC subscriber SDP **offer** (engine → SRS): one send-only audio stream per recorded
/// leg, in order, each on its own endpoint port with its own leg's codec (RFC 7866 §7.1.1; RFC 4566 §5
/// line order `v= o= s= c= t= m=`; RFC 3264 §5.1 `a=sendonly` — the engine only transmits to the SRS,
/// which is the RTPBleed-safe posture: no inbound media is accepted on these endpoints). The stream
/// order is the answer's positional key (RFC 3264 §6).
fn subscriber_offer_sdp(advertised: IpAddr, streams: &[(u16, &CodecSpec)]) -> String {
    let mut sdp = String::new();
    use std::fmt::Write as _;
    // RFC 4566 §5: mandatory lines in order. o= uses a fixed session id/version (one offer per
    // subscription); s=- is the standard "no name"; t=0 0 is an unbounded session.
    // RFC 4566 §5.7: the addrtype (`IP4`/`IP6`) follows the advertised address' family (which matches
    // the bound endpoints'), so a v6 SIPREC tee is offered to the SRS as `c=IN IP6`. The advertised
    // (public) IP is emitted so the SRS can reach the engine; the ports are the bound ones.
    let addrtype = if advertised.is_ipv6() { "IP6" } else { "IP4" };
    let _ = write!(
        sdp,
        "v=0\r\n\
         o=- 0 0 IN {addrtype} {advertised}\r\n\
         s=siphon-rtp-siprec\r\n\
         c=IN {addrtype} {advertised}\r\n\
         t=0 0\r\n",
    );
    for (port, codec) in streams {
        let _ = write!(
            sdp,
            "m=audio {port} RTP/AVP {payload_type}\r\n\
             a=rtpmap:{payload_type} {name}/{clock}{channels}\r\n\
             a=sendonly\r\n",
            payload_type = codec.payload_type,
            name = codec.encoding_name,
            clock = codec.clock_rate_hz,
            // RFC 4566 §6 / RFC 7587 §7 — the one shared rule for the optional /channels suffix.
            channels = sdp::rtpmap_channel_suffix(codec),
        );
    }
    sdp
}

/// The RTP address of every `m=` line of the SRS's answer, in order (`None` for a declined stream:
/// port 0, RFC 3264 §6). A stream's address is its media-level `c=` else the session-level one
/// (RFC 4566 §5.7); an accepted stream with neither, or with a non-IP address, is an error.
fn srs_stream_addresses(sdp: &str) -> Result<Vec<Option<SocketAddr>>, String> {
    struct Stream {
        port: u16,
        connection: Option<IpAddr>,
    }
    let mut session_connection = None;
    let mut streams: Vec<Stream> = Vec::new();
    for line in sdp.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("m=") {
            let port = rest
                .split_whitespace()
                .nth(1)
                .and_then(|field| field.split('/').next())
                .and_then(|field| field.parse::<u16>().ok())
                .ok_or_else(|| format!("malformed m= line: {line}"))?;
            streams.push(Stream {
                port,
                connection: None,
            });
        } else if let Some(rest) = line.strip_prefix("c=") {
            // `c=IN IP4 <address>[/ttl][/count]` (RFC 4566 §5.7).
            let address = rest
                .split_whitespace()
                .nth(2)
                .and_then(|field| field.split('/').next())
                .and_then(|field| field.parse::<IpAddr>().ok())
                .ok_or_else(|| format!("unusable c= line: {line}"))?;
            match streams.last_mut() {
                Some(stream) => stream.connection = Some(address),
                None => session_connection = Some(address),
            }
        }
    }
    if streams.is_empty() {
        return Err("the answer has no m= line".to_string());
    }
    streams
        .into_iter()
        .map(|stream| {
            if stream.port == 0 {
                return Ok(None);
            }
            let address = stream
                .connection
                .or(session_connection)
                .ok_or_else(|| "an accepted stream has no c= address".to_string())?;
            Ok(Some(SocketAddr::new(address, stream.port)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_one_address_per_stream_with_media_level_connection_winning() {
        let sdp = concat!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n",
            "m=audio 4000 RTP/AVP 0\r\n",
            "m=audio 4002 RTP/AVP 8\r\nc=IN IP4 192.0.2.2\r\n",
        );
        assert_eq!(
            srs_stream_addresses(sdp),
            Ok(vec![
                Some("192.0.2.1:4000".parse().unwrap()),
                Some("192.0.2.2:4002".parse().unwrap()),
            ])
        );
    }

    #[test]
    fn a_port_zero_stream_is_declined_even_without_an_address() {
        let sdp = concat!(
            "v=0\r\no=- 1 1 IN IP6 2001:db8::1\r\ns=-\r\nt=0 0\r\n",
            "m=audio 0 RTP/AVP 0\r\n",
            "m=audio 4002 RTP/AVP 8\r\nc=IN IP6 2001:db8::2\r\n",
        );
        assert_eq!(
            srs_stream_addresses(sdp),
            Ok(vec![None, Some("[2001:db8::2]:4002".parse().unwrap())])
        );
    }

    #[test]
    fn malformed_answers_are_errors() {
        assert!(srs_stream_addresses("v=0\r\n").is_err(), "no m= line");
        assert!(
            srs_stream_addresses("v=0\r\nm=audio 4000 RTP/AVP 0\r\n").is_err(),
            "accepted stream without c="
        );
        assert!(
            srs_stream_addresses("v=0\r\nm=audio x RTP/AVP 0\r\n").is_err(),
            "non-numeric port"
        );
        assert!(
            srs_stream_addresses("v=0\r\nc=IN IP4 recorder.invalid\r\nm=audio 4000 RTP/AVP 0\r\n")
                .is_err(),
            "hostname connection address"
        );
    }

    #[test]
    fn the_offer_has_one_sendonly_stream_per_codec_in_order() {
        let pcmu = CodecSpec::new(0, "PCMU", 8000, 1, 20);
        let pcma = CodecSpec::new(8, "PCMA", 8000, 1, 20);
        let offer = subscriber_offer_sdp(
            "192.0.2.10".parse().unwrap(),
            &[(4000, &pcmu), (4002, &pcma)],
        );
        assert_eq!(
            offer,
            concat!(
                "v=0\r\no=- 0 0 IN IP4 192.0.2.10\r\ns=siphon-rtp-siprec\r\n",
                "c=IN IP4 192.0.2.10\r\nt=0 0\r\n",
                "m=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\n",
                "m=audio 4002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendonly\r\n",
            )
        );
    }
}
