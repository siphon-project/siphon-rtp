//! Read-only census verbs: `query`, `list`, `statistics`, `load` and `node_info`.

use siphon_rtp_codec::factory;
use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, EngineStatistics, SessionStats};

use super::{unknown_call, ClientId, Engine};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    pub(super) fn query(&self, client: ClientId, call_id: &str) -> CmdResult {
        let Some(call) = self.calls.get(call_id) else {
            return unknown_call(call_id);
        };
        // A call is invisible to clients that do not own it (A3 — docs §5).
        if !call.admits(client, call_id) {
            return unknown_call(call_id);
        }
        let mut stats = SessionStats::default();
        for endpoint in call.endpoint_ids() {
            let leg = self.datapath.stats(endpoint).unwrap_or_default();
            stats.packets_in += leg.packets_in;
            stats.packets_out += leg.packets_out;
            stats.bytes_in += leg.bytes_in;
            stats.bytes_out += leg.bytes_out;
            stats.packets_lost += leg.packets_dropped;
        }
        // A leg that borrows its endpoint carries what its own actor counted, not the association's.
        for leg in [Some(&call.near), call.far.as_ref()].into_iter().flatten() {
            let counted = self.borrowed_leg_counters(call_id, leg);
            stats.packets_in += counted.packets_in;
            stats.packets_out += counted.packets_out;
            stats.bytes_in += counted.bytes_in;
            stats.bytes_out += counted.bytes_out;
            stats.packets_lost += counted.packets_dropped;
        }
        // The anchored video stream, summed over both legs the way the audio counters are.
        stats.video = [Some(&call.near), call.far.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|leg| self.video_stats(leg))
            .reduce(|mut sum, stats| {
                sum.packets_in += stats.packets_in;
                sum.packets_out += stats.packets_out;
                sum.bytes_in += stats.bytes_in;
                sum.bytes_out += stats.bytes_out;
                sum
            });
        CmdResult::Ok {
            sdp: None,
            duration_ms: None,
            play_id: None,
            recording_id: None,
            to_tag: None,
            stats: Some(stats),
            streams: Vec::new(),
            video_declined: None,
            stream_id: None,
            fax_id: None,
            // Armed or running, so a controller that reconnects can pick the fax up again.
            fax: call
                .fax
                .as_ref()
                .and_then(super::fax_control::FaxArm::status),
        }
    }

    /// Enumerate the live call-ids `client` owns ([`Command::List`]) — a read-only census of the
    /// session registry (rtpengine NG `list`). Scoped to the calling client: a call is invisible to
    /// clients that do not own it (A3 — docs §5), so the listing never leaks another client's
    /// call-ids. Order is unspecified (the `DashMap` is unordered). Cheap and lock-light: a sharded
    /// scan that clones only the matching keys.
    ///
    /// One scope at a time: the `call_id`s of the calls `client` created in exactly `scope`, `None`
    /// being the unscoped calls.
    ///
    /// Still the creating client's calls only, although any client naming a scope may act on a
    /// call in it. A controller reconciles this listing against its own sessions and deletes what
    /// it does not recognise, so listing a peer instance's calls would have each instance tear
    /// down the other's.
    pub(super) fn list(&self, client: ClientId, scope: Option<&str>) -> CmdResult {
        let call_ids = self
            .calls
            .iter()
            .filter(|entry| {
                entry.value().owner == client && super::scope::is_in(entry.key(), scope)
            })
            .map(|entry| super::scope::call_id(entry.key()).to_string())
            .collect();
        CmdResult::List { call_ids }
    }

    /// Read the engine's global process counters ([`Command::Statistics`]) — a read-only snapshot of
    /// the operational metrics surface (rtpengine NG `statistics`). The monotonic counters come from
    /// the shared [`Metrics`] (the same surface `/metrics` renders); `sessions` is the live registry
    /// gauge. Process-wide, not per-client — every client sees the same global figures.
    pub(super) fn statistics(&self) -> CmdResult {
        let snapshot = self.metrics.snapshot();
        CmdResult::Statistics {
            statistics: EngineStatistics {
                offers_total: snapshot.offers_total,
                answers_total: snapshot.answers_total,
                deletes_total: snapshot.deletes_total,
                control_errors_total: snapshot.control_errors_total,
                sessions: self.session_count() as u64,
                rtcp_app_dropped_total: snapshot.rtcp_app_dropped_total,
            },
        }
    }

    /// Report this engine's live load ([`Command::Load`]) for cluster placement — the live session
    /// gauges, the transcoding subset, jemalloc live bytes, host CPU (best effort), and drain state,
    /// all via the shared [`ClusterState`]. Process-wide, not per-client, like `statistics`.
    pub(super) fn load_snapshot(&self) -> CmdResult {
        CmdResult::Load {
            load: self.cluster.load(
                self.session_count() as u64,
                self.transcode_session_count() as u64,
                crate::metrics::jemalloc_allocated_bytes(),
            ),
        }
    }

    /// Describe this engine's static identity and capabilities ([`Command::NodeInfo`]) so a
    /// dispatcher routes a call only to a node that can serve it (codecs, features, capacity).
    pub(super) fn node_info(&self) -> CmdResult {
        CmdResult::NodeInfo {
            node: self.cluster.info(
                engine_version(),
                supported_codecs(),
                self.supported_features(),
            ),
        }
    }
}

/// This engine's software version (the daemon crate version), advertised in `node_info`.
fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The codec payload names this build can transcode, advertised in `node_info` so a dispatcher only
/// routes a call to a node that can serve its codec.
///
/// The list is not kept here. It is [`factory::available_codecs`]: every codec the factory has an
/// arm for, asked of the factory itself, which is also what the offer/answer code asks when it
/// picks a codec. A codec behind a build feature (`amr`, `g729`) is listed exactly when the feature
/// is compiled in, and one with a single direction would not be listed at all: the list has no
/// per-direction field, so advertising such a codec would let a dispatcher route a call the engine
/// then fails at setup. `telephone-event` (RFC 4733) is added because it is not a codec, the media
/// path carries it itself.
pub(super) fn supported_codecs() -> Vec<String> {
    let mut codecs: Vec<String> = factory::available_codecs()
        .into_iter()
        .map(str::to_owned)
        .collect();
    codecs.push("telephone-event".to_owned());
    codecs
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The capability flags this node advertises in `node_info`: what the build ships, plus what
    /// the operator configured on this node.
    fn supported_features(&self) -> Vec<String> {
        let mut features = build_features();
        // `turn_client`: relayed candidates are allocated from a TURN server this node was
        // configured with and offered on ICE legs, so a controller can tell a node that can serve
        // a peer behind a UDP-blocking NAT from one that only offers host candidates.
        if self.turn_client.is_some() {
            features.push("turn_client".to_string());
        }
        // `x3_attach_at_offer`: `attach_x3` is accepted on an offered call before the callee
        // answers, and the first answer's media (early media included) is delivered. Advertised
        // only where X3 is provisioned, since `attach_x3` is refused everywhere else. A controller
        // gates attaching at the INVITE, rather than at the ACK, on this entry.
        if self.x3_config.is_some() {
            features.push("x3_attach_at_offer".to_string());
            // `x3_conference_seat`: an interception follows a call's leg into a conference room, is
            // accepted on a seated call, and can be attached to a seat that joined a room.
            features.push("x3_conference_seat".to_string());
            // `x3_single_leg`: `attach_x3` is accepted on an engine-answered call (`answer_local`),
            // where the caller is the target, and the interception carries across a re-answer of the
            // same dialog and across `offer_far`.
            features.push("x3_single_leg".to_string());
            // `x3_multi_delivery`: a call carries several deliveries (one per `xid` and `delivery`),
            // and `detach_x3` takes an optional `xid` and `delivery`. `x3_ended` and `x3_loss` name
            // the delivery they concern.
            features.push("x3_multi_delivery".to_string());
            // `x3_ws_takeover`: `attach_x3` is accepted on a WebSocket-takeover call (`ws_uri`, or a
            // call taken over with `attach_ws_bridge`), the bridge's media server standing in for the
            // callee, and the interception follows the leg onto a bridge, across a re-point and back.
            features.push("x3_ws_takeover".to_string());
        }
        // `pcap_capture`: the offer's `capture` flag, `start_capture` and `stop_capture` are served,
        // because this node has a pcap spool; without one they are refused. A controller leaves the
        // capture out of an offer to a node that does not advertise it, so the call never fails on
        // it. `pcap_capture_audio_full`: the node's ceiling (`pcap_audio_max`) also allows full
        // audio; without it a request for full audio is refused.
        if let Some(audio_max) = self.captures.audio_max() {
            features.push("pcap_capture".to_string());
            if audio_max == siphon_rtp_proto::CapturePayload::Full {
                features.push("pcap_capture_audio_full".to_string());
            }
        }
        features
    }
}

/// The capability flags this build ships, advertised in `node_info`.
fn build_features() -> Vec<String> {
    vec![
        "relay".to_string(),
        "transcode".to_string(),
        "srtp".to_string(),
        "conference".to_string(),
        // `conference_seat`: a live call's leg seated in a room in place. A controller gates the
        // verb on this entry, so it is advertised only where the verb is served.
        "conference_seat".to_string(),
        // `offer_local`: the engine makes its own offer for a one-legged call whose INVITE carried no
        // SDP, and the caller's answer (`answer`) completes it as an `answer_local` call.
        "offer_local".to_string(),
        // `fax_t38`: the engine is a T.38 fax terminal on a call it terminates: `fax_receive`,
        // `fax_send` and `fax_stop`, the switch to T.38 by the peer's re-offer or by
        // `fax_t38_offer` / `fax_t38_answer` / `fax_t38_cancel`, and `fax_detection`.
        "fax_t38".to_string(),
        // Forwarding rooms for push-to-talk group calls: `forward_join`, `forward_leave` and
        // `forward_set_source`. A controller gates the verbs on this entry, so it is advertised only
        // where they are served.
        "forward_room".to_string(),
        // `forward_set_reception`: switch what one seat of a forwarding room is sent, per stream
        // (3GPP TS 24.581 §6.3.7). A controller gates manual reception mode on this entry.
        "forward_seat_reception".to_string(),
        // `forward_list`: the calling controller identity's own forwarding seats (answered and
        // pending) with their idle time, so a restarted controller can find and free its leftovers.
        "forward_list".to_string(),
        // A seat already reported by `forward_seat_inactive` is reported again, once, to a connection
        // that claims the `controller_id` that seated it. A controller that does not reconcile by
        // listing gates on this entry.
        "forward_seat_inactive_reattach".to_string(),
        // `forward_offer` / `forward_answer`: the room dials a member out (a group call's fan-out),
        // on the same terms `conference_offer` / `conference_answer` dial out of a mixing room.
        "forward_dialout".to_string(),
        // A forwarding-room seat in another codec than the room's is transcoded for (decode once,
        // encode once per codec group), where it used to be refused. A controller gates seating
        // mixed-codec members on this entry.
        "forward_transcode".to_string(),
        // `media: preserve` on `forward_join` / `forward_offer`: the talker's RTP and audio SRTCP are
        // forwarded byte for byte, so end-to-end SRTP (3GPP TS 33.180 §7.5.2) survives, and
        // `profile.key_mgmt` is written as `a=key-mgmt` on the audio section. A controller gates
        // secured MCPTT media on this entry.
        "forward_preserve".to_string(),
        // `profile.media_srtcp_keys` and `set_floor_keys` with `stream: audio` on a `media: preserve`
        // seat: the audio RTCP of the talker is opened under the talker's key and sealed again for
        // each receiver under its own (3GPP TS 33.180 §9.4.1), and a keyed receiver's RTCP is
        // consumed. A controller gates securing preserve-room media RTCP on this entry.
        "forward_preserve_media_srtcp".to_string(),
        // The MCPTT floor-control stream (`m=application <port> udp MCPTT`, 3GPP TS 24.380) is
        // anchored on a forwarding-room seat, and RTCP APP packets travel both ways as
        // `send_rtcp_app` / `rtcp_app`. Controllers gate floor control on these entries.
        "mcptt_floor".to_string(),
        "rtcp_app".to_string(),
        // The same stream under the MCVideo token (`m=application <rtcp port> udp MCVideo`, 3GPP
        // TS 24.581 §4.3.3.1), selected by `profile.transmission_control_formats`, and the label of
        // the browser data channel set by `profile.floor_channel_label`. The engine terminates the
        // stream and treats the RTCP APP names (`MCV0`..`MCV2`) and subtypes as opaque. A controller
        // gates sending either field on this entry; `mcptt_floor` stays for MCPTT-only controllers.
        "transmission_control".to_string(),
        // The floor stream is protected with AEAD_AES_128_GCM SRTCP (3GPP TS 33.180 §9.4) under the
        // `floor_keys` of the profile and `set_floor_keys`. Controllers gate keyed floor control on
        // this entry.
        "floor_srtcp".to_string(),
        // A browser seat's floor control runs over a WebRTC data channel labelled `mcptt-floor`
        // (`m=application … UDP/DTLS/SCTP webrtc-datachannel`, RFC 8841), because a browser cannot
        // send RTCP APP. The same `rtcp_app` / `send_rtcp_app` carry it. A controller gates offering
        // the data channel to a browser on this entry.
        "webrtc_floor_channel".to_string(),
        // Any other WebRTC data channel (RFC 8831) on a two-party call's DTLS leg is a general one:
        // `data_channel_open` / `data_channel_message` / `data_channel_closed` raise it on a queue
        // of its own that is never shed, and `send_data_channel` / `open_data_channel` drive it. A
        // controller gates application signalling over a data channel on this entry.
        "data_channels".to_string(),
        // `answer_local` of an offer whose only section is a WebRTC data channel (RFC 8841) and an
        // `offer_local` whose profile asks for `UDP/DTLS/SCTP` serve a call with data channels and no
        // media; the call's `reoffer` keeps the association across an ICE restart. A controller gates
        // an app that signals over data channels before it adds audio on this entry.
        "data_only_calls".to_string(),
        // `offer` and `answer` take an `association`: the offerer's side of a phone call rides the
        // transport of a data-only call, its audio a bundled `m=audio` added by re-offer. A
        // controller that adds a phone call to an app's data-only session gates on this entry.
        "data_only_association".to_string(),
        // The same `association` with `side: far`: `offer` takes the desk's SDP and returns the
        // session re-offer that rings the app, `answer` takes the app's. A controller that rings an
        // app on its data-only session gates on this entry.
        "data_only_association_ring".to_string(),
        // The floor channel is also negotiated in SDP (RFC 8864): a `forward_join` offer whose data
        // channel section maps the floor label with `a=dcmap` is answered with the mapping and, with
        // `profile.floor_fmtp`, `a=dcsa:<id> fmtp:MCPTT <floor_fmtp>`; `forward_offer` writes the same
        // pair. The channel is open once SCTP is up, with no DATA_CHANNEL_OPEN, so a seat can carry
        // the TS 24.380 §14 `mc_queueing` / `mc_priority` parameters. A controller gates relying on
        // them on a WebRTC seat on this entry.
        "webrtc_floor_dcsa".to_string(),
        // `forward_offer` with a `transport_protocol` of `UDP/TLS/RTP/SAVPF` offers a browser a seat:
        // a WebRTC offer (DTLS-SRTP, ICE-lite, and the `mcptt-floor` data channel when the profile
        // carries `floor_fmtp`), which `forward_answer` seats on the browser's answer. A controller
        // gates inviting a browser member to a group on this entry.
        "forward_offer_webrtc".to_string(),
        // `forward_join` and `forward_offer` take `profile.video` and carry a seat's H.264 `m=video`
        // through a translating room (3GPP TS 24.281 §6.2), and their results report `streams` and
        // `video_declined`. A controller gates asking for video on this entry.
        "forward_video".to_string(),
        // A source change in a video room starts every receiver on a keyframe: the room asks the new
        // source for one (RTCP PLI, then FIR, for what the seat accepted in `a=rtcp-fb`), holds each
        // receiver's video until an IDR, replays the SPS and PPS first, serves receivers' PLI, FIR
        // and NACK, and raises `forward_keyframe`. `forward_offer` offers `RTP/AVPF`. A controller
        // gates relying on a decodable switch on this entry.
        "forward_video_keyframe".to_string(),
        // A video room matches a later seat by H.264 sub-profile and level, not by the exact
        // `profile-level-id` (RFC 6184 §8.2.2): the Table 5 spellings of one sub-profile are one, a
        // seat above the room's level is answered at it, one below it is seated only if it sends
        // without receiving, and `level-asymmetry-allowed` with `max-recv-level` is honoured. A
        // controller gates admitting mixed-level devices to one video room on this entry.
        "forward_video_h264".to_string(),
        // A browser seat (`UDP/TLS/RTP/SAVPF`) carries video too: its `m=video` is answered, and
        // `forward_offer` with that `transport_protocol` offers one, bundled with the audio on the
        // seat's one ICE/DTLS transport (RFC 8843) and protected under the seat's DTLS-SRTP key. Only
        // `nack`, `nack pli` and `ccm fir` are answered (never `transport-cc` or `goog-remb`) and no
        // header extension is. A controller gates offering a browser member video on this entry.
        "forward_video_webrtc".to_string(),
        // A `media: preserve` room carries video too: `RTP/SAVP[F]` (or plain) on an endpoint of its
        // own with no key of the engine's, handed on unchanged from the source under the group keys
        // (3GPP TS 33.180 §7.5.2), in the one payload type the room's first video seat fixed. Video
        // RTCP is hop by hop under each seat's `media_srtcp_keys` (§9.4.1): a source switch and a
        // late joiner are sent one PLI (FIR when only FIR was accepted) under the source's key, a
        // receiver's NACK is answered from the stored original SRTP, and the controller's `key_mgmt`
        // is written on the video section as on the audio one. There is no keyframe gate and no
        // `forward_keyframe` event: the payload is encrypted. A controller gates preserve-room video
        // on this entry.
        "forward_video_preserve".to_string(),
        // Every key SRTCP is sent under has one engine-wide send-index counter (a keyed fingerprint of
        // the key material), so no (key, SSRC, index) repeats across seats, rooms, calls, rejoins,
        // rekeys or streams (RFC 7714 §8). `checkpoint_srtcp_indices` and `restore_srtcp_indices` carry
        // the counters across a failover. A controller gates relying on them on this entry.
        "srtcp_index_ledger".to_string(),
        // A two-party relayed call anchors an offered `m=video` stream when the profile says
        // `video_relay: anchor`: an endpoint pair per leg, the gated latch, RTCP and direction
        // attributes respected, plain RTP. A controller gates sending `video_relay` on this entry.
        "call_video_anchor".to_string(),
        // The anchored stream may be SDES-SRTP (`RTP/SAVP[F]` with an `a=crypto` per video section), per
        // leg: plain to SDES, SDES to plain and SDES to SDES, SRTCP per stream. A controller gates
        // offering secure video on this entry; DTLS-SRTP video is declined.
        "call_video_sdes".to_string(),
        "call_video_dtls".to_string(),
        // `answer_local` with `video_relay: anchor` answers a plain RTP caller's `m=video` up front on
        // the engine's own endpoints (the caller's formats, the complement direction), drops it until
        // a far party answers, and `offer_far` then offers that party the same formats; the relay
        // goes live with one PLI toward each sending party that accepts it. A secure, ICE or
        // WebSocket-bridged caller is refused. A controller gates sending `video_relay` on
        // `answer_local` and `offer_far` on this entry.
        "answer_local_video".to_string(),
        // `conference_join` and `conference_answer` honour a `received-from` hint, so a NATed
        // participant that advertises a private `c=` is gated on, and sent the mix at, its public
        // address. A controller gates sending the hint on this entry.
        "conference_received_from".to_string(),
        "record".to_string(),
        "websocket".to_string(),
        "ng".to_string(),
        "hep".to_string(),
        "ice".to_string(),
        // A controller can tell, without trying it, whether this node understands `reoffer` — and
        // therefore whether it can renegotiate on the existing ports and restart ICE (RFC 8445 §9)
        // rather than replacing the call.
        "reoffer".to_string(),
        // We accept trickled candidates (RFC 8838); we do not send them, because gathering finishes
        // before we answer.
        "trickle".to_string(),
        "turn".to_string(),
        // A controller can tell, before it relies on it, whether this node keys a call by
        // `(scope, call_id)`. A node without the feature reads a scoped frame as an unscoped one.
        "scope".to_string(),
        // A controller can tell, before asking, whether this node writes `format: "ogg_opus"`. A
        // node without it cannot deserialize the variant, and fails the whole control frame rather
        // than recording anything.
        "record_ogg_opus".to_string(),
        // A controller can tell, before relying on it, whether this node answers an `answer_local`
        // offer with the complement of its direction (RFC 3264 §6.1) and sends nothing to a caller
        // that offered `sendonly` or `inactive`. A node without it answers `sendonly` with
        // `sendonly` and sends that caller comfort noise — what a SIPREC stream answered as its own
        // call must not get — and a controller has no other way to tell, since the behaviour is the
        // engine's, not the contract crate's.
        "answer_local_direction".to_string(),
        "record_multi_source".to_string(),
        "record_live_sources".to_string(),
        "ws_tee_multi_source".to_string(),
        // `attach_ws_tee` / `detach_ws_tee` take a `stream_id`, so a call carries several tees. An
        // older engine ignores the field and replaces the call's one tee, silently ending the first
        // consumer, so a controller gates attaching a second tee on this entry.
        "ws_tee_streams".to_string(),
        // `attach_ws_split` / `detach_ws_split`: both legs of a live two-party call on one duplex
        // stereo WebSocket, the parties isolated from each other, on a plain relay and on every
        // crypto bridge (docs/control/json.md). A controller gates the verb on this entry.
        "ws_split".to_string(),
        // `conference_join`, `conference_offer` and `conference_seat` take `dtmf: "forward"`, and
        // `conference_route` can switch it live: the room regenerates that seat's RFC 4733
        // telephone-events toward every other seat, in each seat's own payload type and clock. A
        // controller gates sending the option on this entry; an older engine would ignore the field
        // and drop the digits.
        "conference_dtmf".to_string(),
        // `attach_ws_bridge` takes `metadata`, an opaque JSON object sent in the bot's `start`
        // frame. A controller gates sending the field on this entry; an older engine would ignore it,
        // answer ok and send a `start` frame without it.
        "ws_bridge_metadata".to_string(),
        // `attach_ws_bridge` takes over the offerer of a secure (SDES, DTLS), ICE or transcoding call
        // from inside the media actor, instead of refusing it (`ws-takeover-secure-offerer`,
        // `-ice-offerer`, `-not-a-plain-relay`), and parks the other party. A controller gates
        // sending the verb for such a call on this entry; an older engine refuses it.
        "ws_takeover_actor".to_string(),
        // `attach_ws_bridge` takes `party: "answerer"` (the call's `to_tag` leg) and parks the
        // offerer, and `ws_bridge_started` / `ws_bridge_ended` carry the `party` they are about. A
        // controller gates sending the field on this entry; an older engine would ignore it and take
        // the offerer, which is the wrong party of a live call.
        "ws_takeover_party".to_string(),
        // `attach_ws_bridge` takes `mode` (`takeover`, `join` or `whisper`) and `whisper_to`, and
        // `ws_bridge_started` / `ws_bridge_ended` carry them: a bot joins a running two-party call
        // as a third participant, heard by both parties (`join`) or by one (`whisper`), on a plain,
        // secure, ICE or transcoding call, with a checkpointed joined call restored without its bot
        // (`ws_bridge_ended` `restored`). An engine without it ignores both fields and takes over
        // the offerer, so a controller sends a mode other than `takeover` only when this is listed.
        "ws_bridge_join".to_string(),
        // `join_leg` / `unjoin_leg`: a browser's keyed DTLS-SRTP leg joined with another call's leg
        // in one relay, with no handshake and no re-INVITE. Advertised only once everything a call
        // can carry follows its leg through the join: a hold or re-offer of either call, decoded
        // recordings, DTMF blocks, lawful interception, WebSocket tees and SIPREC subscriptions, a
        // two-party host's recording, and a pcap capture (the same file). A controller gates sending
        // the verb on this entry; what is still refused is named in docs/control/json.md (among it a
        // pcap recording, `start_recording` with `format: pcap`, a WebSocket bridge or split, echo,
        // text and a DTLS leg on both sides).
        "join_leg".to_string(),
    ]
}
