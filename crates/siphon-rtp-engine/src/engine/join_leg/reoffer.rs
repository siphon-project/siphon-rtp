//! A `reoffer` of a joined call (RFC 3264 §8): the restricted form a join answers.
//!
//! The re-offer takes the existing single-leg path, so it answers its own party with its own `o=`
//! (the version raised by one), ICE credentials and DTLS identity, and the call keeps its own dialog
//! state. What the join adds is what it must not change under the relay: the codec and the DTLS
//! association are refused by name before anything is written, and a party's new direction (a hold,
//! or the resume after it) reaches the relay's egress gates for that party alone.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::CmdResult;

use crate::sdp;

use super::super::negotiate::{answerer_dtls_setup, same_codec, setup_for_role};
use super::super::reoffer::is_real_address;
use super::super::{error_result, ClientId, Engine};
use super::plan::JoinRole;

/// A lent leg's DTLS identity as an answer restates it: fingerprint, `a=setup`, `a=tls-id`.
pub(in crate::engine) type DtlsAdvertisement = (sdp::Fingerprint, sdp::Setup, Option<String>);

/// The refusal of a joined call's re-offer that moves the codec the relay decodes and encodes.
pub(in crate::engine) const CODEC_CHANGED: &str = "join-leg-codec-changed";
/// The refusal of a joined call's re-offer that asks for a new DTLS association (RFC 8842 §3.1).
pub(in crate::engine) const DTLS_CHANGED: &str = "join-leg-dtls-changed";
/// The refusal of a joined call's re-offer that adds a stream the relay does not carry.
pub(in crate::engine) const MEDIA_KINDS: &str = "join-leg-media-kinds";
/// A re-offer of a non-ICE joined leg names another media address.
pub(in crate::engine) const ADDRESS_CHANGED: &str = "join-leg-address-changed";
/// A re-offer of the host leg changes how it is keyed (plain, SDES or DTLS-SRTP).
pub(in crate::engine) const KEYING_CHANGED: &str = "join-leg-keying-changed";
/// A re-offer outlasted the wait of the end of its join, which ended the join.
pub(in crate::engine) const JOIN_ENDED: &str = "join-leg-ended";
/// The joined relay could not be told the new direction in time.
pub(in crate::engine) const GATE_UNDELIVERED: &str = "join-leg-gate-undelivered";

/// What [`Engine::dtls_association_refusal`] names when it refuses.
pub(in crate::engine) struct AssociationRefusal<'a> {
    /// The verb the refusal answers (`reoffer`, or `answer` for the answer to a later offer).
    pub verb: &'a str,
    /// The refusal's token, the first word of the error reason.
    pub token: &'a str,
    /// The leg as the reason words it ("the lent leg").
    pub leg: &'a str,
    /// Whether the re-offer's `a=tls-id` must be the one the association was keyed under.
    pub compare_tls_id: bool,
    /// Whether a leg with no association is itself a refusal.
    pub require_association: bool,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Why a re-offer of a joined call cannot be taken, or `None` (the call is not joined, the
    /// re-offer is not for its leg, or it restates the leg as it is). Asked before anything is
    /// reserved or written, so a refusal leaves both calls exactly as they were.
    ///
    /// - The re-offer still lists the codec the relay runs for the party (RFC 3264 §8: it restates
    ///   the whole session); the answer then carries that codec alone, so the party cannot move to
    ///   another one the relay would not decode.
    /// - It adds no text or image stream: the join refuses those legs.
    /// - On the lent DTLS-SRTP leg it restates the association it keys: the same certificate
    ///   fingerprint, a compatible `a=setup` (the roles never swap, RFC 5763 §5) and the same
    ///   `a=tls-id`. A change to any of them is a new association (RFC 8842 §3.1), which the join's
    ///   relay would never be keyed for, so it is refused as `association-dtls-changed` is.
    pub(in crate::engine) fn joined_reoffer_refusal(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        sdp_text: &str,
    ) -> Option<CmdResult> {
        let joined = self.joins.peer_of(call_id)?;
        let info = sdp::parse(sdp_text).ok()?;
        let (negotiated, endpoint, previous, previous_rtcp, sdes) = {
            let call = self.calls.get(call_id)?;
            if !call.admits(client, call_id) || call.from_tag != from_tag {
                return None;
            }
            (
                call.near_codec.clone(),
                call.caller_leg().rtp.id,
                call.near
                    .remote_rtp
                    .filter(is_real_address)
                    .or(call.near_last_real_remote),
                // A leg that keeps RTCP on a port of its own is relayed to it as it was joined.
                call.near
                    .rtcp
                    .and(call.near.remote_rtcp.filter(is_real_address))
                    .or(call.near.rtcp.and(call.near_last_real_remote_rtcp)),
                call.near_local_crypto.is_some(),
            )
        };
        let refuse = |token: &str, reason: &str| {
            Some(error_result("reoffer", &format!("{token}: {reason}")))
        };
        let reoffered = info.audio_codecs();
        if let Some(negotiated) = negotiated {
            if !reoffered.is_empty()
                && !reoffered
                    .iter()
                    .any(|offered| same_codec(offered, &negotiated))
            {
                return refuse(
                    CODEC_CHANGED,
                    &format!(
                        "the re-offer no longer lists {}, which the join's relay runs; the codec \
                         cannot change while the call is joined",
                        negotiated.encoding_name
                    ),
                );
            }
        }
        // A host whose kept leg is DTLS-SRTP keeps the association it is keyed under, as a lent leg does.
        let dtls_host = joined.role == JoinRole::Host
            && self.dtls_bridge().association_identity(endpoint).is_some();
        if joined.role == JoinRole::Host && dtls_host {
            if !info.dtls {
                return refuse(
                    KEYING_CHANGED,
                    "the re-offer changes how the host leg is keyed (DTLS-SRTP, RFC 5764); \
                     the keying cannot change while the call is joined",
                );
            }
        } else if joined.role == JoinRole::Host {
            // RFC 3264 §8.3: the keying of a stream is part of what a re-offer restates. The relay
            // runs the host's transport as negotiated (plain RTP, or SDES-SRTP under the keys the
            // engine holds), so a re-offer that changes the profile or drops the key is refused
            // rather than echoed back as an answer the relay does not honour.
            // The profile decides (RFC 4568 §3.1.4): an `a=crypto` on a plain RTP/AVP section is
            // ignorable and is not a change; the answer carries none.
            let keyed = info.secure || info.dtls;
            let sdes_offered = info.secure && info.crypto.first().is_some_and(|c| c.is_keyable());
            if (sdes && !sdes_offered) || (!sdes && keyed) {
                return refuse(
                    KEYING_CHANGED,
                    "the re-offer changes how the host leg is keyed (plain RTP or SDES-SRTP, RFC 4568); \
                     the keying cannot change while the call is joined",
                );
            }
        }
        // RFC 3264 §8.3, RFC 3550 §8: a leg that does not run ICE is relayed to the address the
        // join was made with. A re-offer that names another real address (a hold's `0.0.0.0` or
        // port 0 names none) would be answered while the relay kept sending to the old one, so it
        // is refused; a leg that runs ICE follows its validated pair (RFC 8445 §9.3) instead.
        if !self.runs_ice(endpoint)
            && super::super::reoffer::moved_between(previous, info.remote_rtp)
        {
            return refuse(
                ADDRESS_CHANGED,
                "the re-offer moves the leg's media address, and the join's relay keeps sending to \
                 the old one; an address cannot change while the call is joined",
            );
        }
        // The same for the RTCP port a host keeps (RFC 3605): the relay aims the host's RTCP at the
        // address the join was made with, so a re-offer that moves only that address is refused as
        // an RTP move is. A hold's `0.0.0.0` is no move.
        if !self.runs_ice(endpoint)
            && super::super::reoffer::moved_between(previous_rtcp, info.remote_rtcp)
        {
            return refuse(
                ADDRESS_CHANGED,
                "the re-offer moves the leg's RTCP address, and the join's relay keeps sending to \
                 the old one; an address cannot change while the call is joined",
            );
        }
        if info.text.is_some() || info.image.is_some() {
            return refuse(
                MEDIA_KINDS,
                "the join's relay carries audio alone; a text or image stream cannot be added \
                 while the call is joined",
            );
        }
        if joined.role == JoinRole::Lender || dtls_host {
            return self.dtls_association_refusal(
                endpoint,
                &info,
                AssociationRefusal {
                    verb: "reoffer",
                    token: DTLS_CHANGED,
                    leg: if dtls_host {
                        "the host leg"
                    } else {
                        "the lent leg"
                    },
                    compare_tls_id: true,
                    require_association: true,
                },
            );
        }
        None
    }

    /// The refusal of a re-offer that is not the association the leg is keyed under: a lent leg's
    /// (`join-leg-dtls-changed`) or a single-leg call's (`reoffer-dtls-changed`). `None` when the
    /// re-offer restates the association, or, for a leg that need not have one, when it has none.
    pub(in crate::engine) fn dtls_association_refusal(
        &self,
        endpoint: siphon_rtp_datapath::EndpointId,
        info: &sdp::MediaInfo,
        context: AssociationRefusal<'_>,
    ) -> Option<CmdResult> {
        let AssociationRefusal {
            verb,
            token,
            leg,
            compare_tls_id,
            require_association,
        } = context;
        let refuse = |reason: &str| Some(error_result(verb, &format!("{token}: {reason}")));
        let Some((peer, role, tls_ids)) = self.dtls_bridge().association_identity(endpoint) else {
            return require_association.then(|| {
                error_result(
                    verb,
                    &format!("{token}: {leg} has no DTLS association to restate"),
                )
            });
        };
        let Some(fingerprint) = info.fingerprint.as_ref().filter(|_| info.dtls) else {
            return refuse(&format!(
                "{leg} is DTLS-SRTP (RFC 5764) and the re-offer carries no fingerprint"
            ));
        };
        if !fingerprint
            .hash_function
            .eq_ignore_ascii_case(&peer.hash_function)
            || fingerprint.bytes != peer.bytes
        {
            return refuse("the re-offer carries another certificate fingerprint (RFC 8842 §3.1)");
        }
        if compare_tls_id && info.tls_id != tls_ids.peer {
            return refuse("the re-offer carries another a=tls-id (RFC 8842 §3.1)");
        }
        // RFC 5763 §5: an existing association keeps its roles. `actpass` (and `holdconn`) leave the
        // choice to the answerer, which keeps the one it has; `active` or `passive` must agree with it.
        let wanted = match info.setup {
            Some(sdp::Setup::Actpass | sdp::Setup::Holdconn) => None,
            other => Some(answerer_dtls_setup(other, None).1),
        };
        if wanted.is_some_and(|wanted| wanted != role) {
            return refuse("the re-offer swaps the DTLS roles (RFC 5763 §5)");
        }
        None
    }

    /// The engine's own DTLS identity toward the caller leg of a call, as a re-offer's answer
    /// restates it: its certificate fingerprint, the `a=setup` of the role the association runs
    /// (RFC 5763 §5: an existing association keeps its roles) and the `a=tls-id` it answered with
    /// (RFC 8842 §5.5: a subsequent exchange keeps the association). `None` when the leg runs no
    /// association.
    pub(in crate::engine) fn association_dtls_advertisement(
        &self,
        call_id: &str,
    ) -> Option<DtlsAdvertisement> {
        let endpoint = self.calls.get(call_id)?.caller_leg().rtp.id;
        let (_, role, tls_ids) = self.dtls_bridge().association_identity(endpoint)?;
        Some((
            self.engine_fingerprint()?,
            setup_for_role(role),
            tls_ids.local,
        ))
    }

    /// [`Self::association_dtls_advertisement`] for a re-offer of a call in `joined`'s role: `None`
    /// unless it is the lender, the refusal when the lender has no association to restate.
    pub(in crate::engine) fn lent_dtls_for(
        &self,
        call_id: &str,
        joined: Option<JoinRole>,
    ) -> Result<Option<DtlsAdvertisement>, Box<CmdResult>> {
        if joined != Some(JoinRole::Lender) {
            return Ok(None);
        }
        self.association_dtls_advertisement(call_id)
            .map(Some)
            .ok_or_else(|| {
                Box::new(error_result(
                    "re-offer DTLS-SRTP",
                    &"the lent leg has no DTLS association to restate",
                ))
            })
    }

    /// Tell the relay of the join `call_id` is part of whether each party receives media, with
    /// `call_id`'s own party taking the direction `offered` asks for (a zero address holds as well) and the other party
    /// keeping the direction its call holds (RFC 3264 §6.1, §8.4): a hold or a direction change of one
    /// party stops the egress toward it and leaves the other party's stream alone.
    ///
    /// The control message is delivered, not offered: it waits for room in the relay's mailbox for a
    /// short bound, and a relay that cannot take it fails the verb, so an answer never claims a
    /// direction the relay does not apply. It is called after every refusal of the re-offer and before
    /// the first write, with the join's claim held; it also answers `join-leg-ended` when the join is
    /// no longer standing (a forced end of the join, see `Joins::take_pair`), so a re-offer that
    /// outlasted the end's wait leaves the dissolved calls as the dissolve left them.
    pub(in crate::engine) async fn commit_joined_reoffer(
        &self,
        call_id: &str,
        offered: &sdp::MediaInfo,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, Box<CmdResult>> {
        const DELIVERY_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
        #[cfg(test)]
        self.join_pause
            .at(super::JoinPoint::JoinedReofferCommit)
            .await;
        let ended = || {
            Box::new(error_result(
                "re-offer",
                &format!("{JOIN_ENDED}: the join ended while the re-offer was answered; nothing was changed"),
            ))
        };
        let (Some((host, lender)), Some(own)) = (
            self.joins.pair_of(call_id),
            self.joins.peer_of(call_id).map(|joined| joined.role),
        ) else {
            return Err(ended());
        };
        let peer_id = if call_id == host { &lender } else { &host };
        // A peer call that is gone is being deleted and its join is ending: its gate stays closed,
        // and the calls settle from their own state.
        let peer_receives = self.calls.get(peer_id.as_str()).is_some_and(|call| {
            self.leg_receives(
                call.near_direction,
                call.near.remote_rtp,
                call.caller_leg().rtp.id,
            )
        });
        let endpoint = self.calls.get(call_id).map(|call| call.caller_leg().rtp.id);
        let own_receives = endpoint.is_some_and(|endpoint| {
            self.leg_receives(offered.direction, Some(offered.remote_rtp), endpoint)
        });
        let (toward_a, toward_b) = match own {
            JoinRole::Host => (own_receives, peer_receives),
            JoinRole::Lender => (peer_receives, own_receives),
        };
        let delivered = self
            .media
            .control_within(
                &host,
                crate::media_pipeline::MediaControl::SetEgressGates { toward_a, toward_b },
                DELIVERY_WAIT,
            )
            .await;
        if !delivered {
            tracing::error!(
                target: "siphon_rtp::media",
                call_id,
                host = %host,
                "a joined call's direction did not reach its relay (no actor, or its mailbox stayed full)"
            );
            return Err(Box::new(error_result(
                "re-offer",
                &format!("{GATE_UNDELIVERED}: the relay did not take the new direction; nothing was changed"),
            )));
        }
        // The interception lock is what the end of a join takes to take its pair (`end_pair` holds it
        // across `take_pair` and the dissolve, and drops it before it sleeps between tries), so
        // holding it from this look to the last write makes the two exclusive. Nothing here waits on
        // the end of the join, which never waits on this verb while holding the lock.
        let changing = self.x3_sessions.lock.lock().await;
        if self.joins.pair_of(call_id).is_none() {
            return Err(ended());
        }
        Ok(changing)
    }
}

/// `reply`, an answer the engine wrote, with its audio direction the complement of the `offered` one
/// (RFC 3264 §6.1): a hold offered as `sendonly` is answered `recvonly`.
pub(in crate::engine) fn with_answered_direction(
    mut reply: CmdResult,
    offered: sdp::MediaDirection,
) -> CmdResult {
    if let CmdResult::Ok {
        sdp: Some(description),
        ..
    } = &mut reply
    {
        *description = sdp::answer_direction(description, offered);
    }
    reply
}

/// `reply` with the transport and keying lines of every declined (port 0) video section removed: the
/// section keeps its `m=` line, `c=` line and codecs (RFC 3264 section 6), and carries none of the
/// offerer's own certificate fingerprint, DTLS role, ICE session or SDES key echoed back. A declined
/// section's `mid` also leaves the `a=group:BUNDLE` line (RFC 8843 section 7.3.3: a rejected section
/// is not part of the group).
pub(in crate::engine) fn with_bare_declined_video(mut reply: CmdResult) -> CmdResult {
    let CmdResult::Ok {
        sdp: Some(description),
        ..
    } = &mut reply
    else {
        return reply;
    };
    let mut declined = false;
    let mut declined_mids: Vec<&str> = Vec::new();
    for line in description.split(line_ending(description)) {
        if line.starts_with("m=") {
            declined = line.starts_with("m=video 0 ");
        } else if let Some(mid) = line.strip_prefix("a=mid:").filter(|_| declined) {
            declined_mids.push(mid);
        }
    }
    declined = false;
    let mut kept: Vec<String> = Vec::new();
    for line in description.split(line_ending(description)) {
        if line.starts_with("m=") {
            declined = line.starts_with("m=video 0 ");
        }
        let transport = line.starts_with("a=fingerprint:")
            || line.starts_with("a=setup:")
            || line.starts_with("a=tls-id:")
            || line.starts_with("a=crypto:")
            || line.starts_with("a=candidate:")
            || line.starts_with("a=ice-")
            || line == "a=end-of-candidates";
        if declined && transport {
            continue;
        }
        match line.strip_prefix("a=group:BUNDLE") {
            Some(members) if !declined_mids.is_empty() => {
                let listed: Vec<&str> = members
                    .split_whitespace()
                    .filter(|mid| !declined_mids.contains(mid))
                    .collect();
                if !listed.is_empty() {
                    kept.push(format!("a=group:BUNDLE {}", listed.join(" ")));
                }
            }
            _ => kept.push(line.to_string()),
        }
    }
    *description = kept.join(line_ending(description));
    reply
}

/// `reply` without any `a=crypto` line: a plain host that restates `RTP/AVP` with an unused key
/// (RFC 4568 section 3.1.4: ignorable on a profile that does not use it) is answered plain.
pub(in crate::engine) fn without_crypto(mut reply: CmdResult) -> CmdResult {
    if let CmdResult::Ok {
        sdp: Some(description),
        ..
    } = &mut reply
    {
        *description = description
            .split(line_ending(description))
            .filter(|line| !line.starts_with("a=crypto:"))
            .collect::<Vec<_>>()
            .join(line_ending(description));
    }
    reply
}

/// The line ending `description` uses: a description with no CRLF is read and written LF-only.
fn line_ending(description: &str) -> &'static str {
    if description.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}
