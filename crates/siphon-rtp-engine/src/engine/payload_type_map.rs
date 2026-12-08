//! The payload-type translation between the two parties of a bridged call.
//!
//! RFC 3264 §8.3.2: a party's agreed payload-type numbers stay stable for the session. When the
//! controller names what the party an SDP is delivered to has already agreed
//! ([`ProfileFlags::receiver_formats`](siphon_rtp_proto::ProfileFlags::receiver_formats)), the SDP is
//! presented in the receiver's numbers (see [`crate::sdp::renumber_to_receiver`]), and the two parties
//! then use different numbers for the same format. This is the table of that difference, one list per
//! direction of travel: a packet from one party carries that party's number, and the other party
//! expects its own.
//!
//! Only the formats whose numbers differ are stored. A call whose parties already agree on every
//! number has an identity map, which holds nothing, so such a call is exactly what it was before.
//!
//! The map describes **relayed** media. A transcoded direction re-encodes and stamps the number of its
//! own codec, which [`PayloadTypeMap::settle_near`] keeps in step with what the party was shown.

use siphon_rtp_codec::factory::CodecSpec;

use siphon_rtp_datapath::Datapath;

use super::{Engine, Party};
use crate::ha::PayloadTypeMapSnapshot;
use crate::sdp::TelephoneEvent;

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Carry a locally answered caller and the far party that answered its `offer_far` on the
    /// numbers each of them uses (RFC 3264 §8.3.2): the relay the far answer just installed
    /// forwards the caller's packets on the far party's numbers and the far party's on the caller's.
    /// `far` is what the far party answered the caller's codec and event stream on, `None` when the
    /// call transcodes (which stamps its own numbers).
    pub(super) async fn relay_local_caller_numbers(
        &self,
        call_id: &str,
        local: &super::offer_far::LocalAnswer,
        far: Option<(u8, Option<u8>)>,
    ) -> Result<(), String> {
        let Some(far) = far else {
            return Ok(());
        };
        let map = {
            let Some(call) = self.calls.get(call_id) else {
                return Ok(());
            };
            let heard = (
                local.codec.payload_type,
                local.telephone_event.map(|event| event.payload_type),
            );
            let sends = call.local_ingress().map_or(heard, |ingress| {
                (ingress.audio_payload_type, ingress.event_payload_type)
            });
            PayloadTypeMap::between_caller_and_far(sends, heard, far)
        };
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.payload_type_map = map;
        }
        self.sync_payload_type_map(call_id).await
    }

    /// Make the call's media path carry what [`PayloadTypeMap`] says (RFC 3264 §8.3.2).
    ///
    /// * A plain relay: while the map translates anything the call is held in the userspace relay
    ///   (`PromotionReason::PayloadTypeMap`), because the in-kernel `Forward` path cannot rewrite a
    ///   packet, and the relay's directions take the map. Once it is the identity again the hold is
    ///   released and the call goes back to the kernel.
    /// * A crypto bridge: each endpoint's flow carries its party's translation on the plaintext
    ///   between the two transforms; an identity map clears it.
    /// * A transcoded call stamps the numbers of its own codecs (see [`PayloadTypeMap::settle_near`]),
    ///   so there is nothing to carry.
    ///
    /// # Errors
    /// The reason when the userspace relay a translation needs could not be set up. The call must
    /// not be left forwarding packets on the wrong numbers, so the caller reports it.
    pub(super) async fn sync_payload_type_map(&self, call_id: &str) -> Result<(), String> {
        let Some((plain_relay, pipeline, map, held, near_endpoint, far_endpoint)) = self
            .owned_call_internal(call_id, |call| {
                (
                    relays_plain(call.pipeline, !call.relay_flows.is_empty()),
                    call.pipeline,
                    call.payload_type_map.clone(),
                    call.promotion_reasons
                        .contains(&super::PromotionReason::PayloadTypeMap),
                    call.near.rtp.id,
                    call.far.as_ref().map(|far| far.rtp.id),
                )
            })
        else {
            return Ok(());
        };
        let translating = !map.is_identity();
        let (from_near, from_far) = map.entries();
        if plain_relay {
            if !translating {
                if held {
                    self.release_userspace_hold(call_id, super::PromotionReason::PayloadTypeMap)
                        .await;
                }
                return Ok(());
            }
            self.hold_in_userspace(
                call_id,
                super::PromotionReason::PayloadTypeMap,
                super::PromoteMode::RelayOnly,
            )
            .await?;
            // An actor that was already up (another hold promoted it first) learns the map now.
            self.media.control(
                call_id,
                crate::media_pipeline::MediaControl::SetPayloadTypeMap {
                    a_to_b: from_near,
                    b_to_a: from_far,
                },
            );
        } else if pipeline.is_crypto_bridge() {
            if let Some(far_endpoint) = far_endpoint {
                let near_took = self.bridge.set_payload_type_map(near_endpoint, &from_near);
                let far_took = self.bridge.set_payload_type_map(far_endpoint, &from_far);
                if translating && !(near_took && far_took) {
                    return Err("the call's crypto bridge is no longer installed".to_string());
                }
            }
        }
        Ok(())
    }

    /// Record what a re-offer from `offerer` did to the parties' numbers: the other party was shown
    /// the offerer's SDP in its own numbers where `receiver_formats` named some, and in the offerer's
    /// where it named none, which is no translation. Every presentation replaces the map, so a
    /// re-offer without `receiver_formats` returns the call to the numbers it always relayed.
    ///
    /// # Errors
    /// The refusal ([`end_to_end_srtp_refusal`]) when the call's SRTP runs end to end between the
    /// parties and the presentation moved a number; the call is left as it was.
    pub(super) fn record_reoffer_numbers(
        &self,
        call_id: &str,
        offerer: Party,
        changes: &[(u8, u8)],
    ) -> Result<(), Box<siphon_rtp_proto::CmdResult>> {
        let receiver = match offerer {
            Party::Near => Party::Far,
            Party::Far => Party::Near,
        };
        if let Some(mut call) = self.calls.get_mut(call_id) {
            let end_to_end = relays_plain(call.pipeline, !call.relay_flows.is_empty())
                && call.near_secure
                && call.near_local_crypto.is_none()
                && call.near_dtls.is_none();
            if end_to_end && !changes.is_empty() {
                return Err(Box::new(end_to_end_srtp_refusal("reoffer")));
            }
            call.payload_type_map = PayloadTypeMap::from_presentation(receiver, changes);
        }
        Ok(())
    }
}

/// Whether the call is a plain relay: on the in-kernel path, or promoted off it to the userspace
/// relay (which leaves `Media` on the call and the relay's `Forward` rules stored for the way back).
/// A call that transcodes stores none.
fn relays_plain(pipeline: super::PipelineKind, has_stored_relay: bool) -> bool {
    pipeline == super::PipelineKind::Passthrough || has_stored_relay
}

/// The refusal of a payload-type translation on a call whose SRTP the engine only relays: DTLS-SRTP
/// (RFC 5764) or SDES (RFC 4568) keying that runs end to end between the parties. SRTP authenticates
/// the whole RTP header, the payload-type field included (RFC 3711 §3.4), so a relay that carried
/// each packet on the receiver's number would make every packet fail its authentication tag.
/// Terminating the keying on the engine (so it holds a key for each party) is what makes the
/// translation possible.
pub(super) fn end_to_end_srtp_refusal(verb: &str) -> siphon_rtp_proto::CmdResult {
    siphon_rtp_proto::CmdResult::Error {
        reason: format!(
            "{verb}: payload-type-map-needs-termination: the parties number a format differently \
             (receiver_formats), but the call's SRTP runs end to end between them and a packet \
             carried on another payload type would fail its authentication (RFC 3711 §3.4); \
             terminate the keying on the engine (a plain or SDES far leg, `dtls` and `transport` \
             directives) or present both parties the same numbers"
        ),
    }
}

/// One direction's `(number the sender uses, number the receiver expects)` pairs.
pub(super) type Entries = Vec<(u8, u8)>;

/// What a presentation moved, as `(number before, number presented)`.
pub(super) type PayloadTypeChanges = Vec<(u8, u8)>;

/// Payload-type translation between the near and far party of a call; see the module documentation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct PayloadTypeMap {
    /// `(number the near party sends, number the far party expects)`.
    from_near: Vec<(u8, u8)>,
    /// `(number the far party sends, number the near party expects)`.
    from_far: Vec<(u8, u8)>,
}

impl PayloadTypeMap {
    /// The map after an SDP was presented to `receiver` in its own numbers. `changes` is what
    /// [`crate::sdp::renumber_to_receiver`] moved, as `(number in the other party's SDP, number the
    /// receiver was shown)`; each pair is one format, so it translates in both directions.
    pub(super) fn from_presentation(receiver: Party, changes: &[(u8, u8)]) -> Self {
        let toward_receiver = changes.to_vec();
        let toward_other = changes.iter().map(|&(other, own)| (own, other)).collect();
        match receiver {
            Party::Far => Self {
                from_near: toward_receiver,
                from_far: toward_other,
            },
            Party::Near => Self {
                from_far: toward_receiver,
                from_near: toward_other,
            },
        }
    }

    /// The map of a locally answered caller relayed to the far party that answered the engine's
    /// `offer_far` (RFC 3264 §8.3.2): the caller sends on `caller_sends` and is sent `caller_hears`
    /// (the numbers of its own offer and answer, which differ on an `offer_local` call), the far party
    /// uses `far` for the same formats. Each pair is `(audio, event)`; a format the far party did not
    /// answer, or the caller does not run, translates nothing.
    pub(super) fn between_caller_and_far(
        caller_sends: (u8, Option<u8>),
        caller_hears: (u8, Option<u8>),
        far: (u8, Option<u8>),
    ) -> Self {
        let mut map = Self::default();
        let formats = [
            (caller_sends.0, caller_hears.0, Some(far.0)),
            (
                caller_sends.1.unwrap_or_default(),
                caller_hears.1.unwrap_or_default(),
                caller_sends.1.zip(caller_hears.1).and(far.1),
            ),
        ];
        for (sends, hears, far) in formats {
            let Some(far) = far else { continue };
            if sends != far {
                map.from_near.push((sends, far));
            }
            if far != hears {
                map.from_far.push((far, hears));
            }
        }
        map
    }

    /// The two directions' translations as a relay applies them: `(what a packet from the near party
    /// becomes toward the far party, what a packet from the far party becomes toward the near one)`,
    /// each a list of `(number it carries, number to carry)`.
    pub(super) fn entries(&self) -> (Entries, Entries) {
        (self.from_near.clone(), self.from_far.clone())
    }

    /// Whether the two parties use the same number for every format, so nothing is translated.
    pub(super) fn is_identity(&self) -> bool {
        self.from_near.is_empty() && self.from_far.is_empty()
    }

    /// The number a packet from `from` that carries `payload_type` has toward the other party. A number
    /// the map does not hold is the same on both sides.
    pub(super) fn translate(&self, from: Party, payload_type: u8) -> u8 {
        let entries = match from {
            Party::Near => &self.from_near,
            Party::Far => &self.from_far,
        };
        entries
            .iter()
            .find(|(sent, _)| *sent == payload_type)
            .map_or(payload_type, |(_, expected)| *expected)
    }

    /// The near party's codec and event numbers once the answer showed it the receiver's numbers: the
    /// codec the call stored carries the number the party was shown for it (RFC 3264 §8.3.2), and so
    /// does the event stream. On a relayed call the event number comes from the answer's own event
    /// (`answered_event`, in the answerer's numbers); on a transcoded one the presentation was built
    /// from the stored event, whose number is the key.
    pub(super) fn settle_near(
        &self,
        codec: Option<CodecSpec>,
        event: Option<TelephoneEvent>,
        answered_event: Option<TelephoneEvent>,
        transcoding: bool,
    ) -> (Option<CodecSpec>, Option<TelephoneEvent>) {
        let codec = codec.map(|spec| CodecSpec {
            payload_type: self.translate(Party::Far, spec.payload_type),
            ..spec
        });
        let event_of = |event: TelephoneEvent| TelephoneEvent {
            payload_type: self.translate(Party::Far, event.payload_type),
            ..event
        };
        let event = if transcoding {
            event.map(event_of)
        } else {
            answered_event.map(event_of).or(event)
        };
        (codec, event)
    }

    /// The map as the HA checkpoint carries it.
    pub(super) fn snapshot(&self) -> PayloadTypeMapSnapshot {
        PayloadTypeMapSnapshot {
            from_near: self.from_near.clone(),
            from_far: self.from_far.clone(),
        }
    }

    /// The map a checkpoint carried.
    ///
    /// # Errors
    /// The reason when a number is not a payload type (RFC 3550 §5.1: 0 to 127) or one number is
    /// translated twice, which no map this engine wrote can be.
    pub(super) fn restore(snapshot: &PayloadTypeMapSnapshot) -> Result<Self, String> {
        for entries in [&snapshot.from_near, &snapshot.from_far] {
            for (index, (sent, expected)) in entries.iter().enumerate() {
                if *sent > 127 || *expected > 127 {
                    return Err(format!("payload type {sent} -> {expected} is above 127"));
                }
                if entries[..index].iter().any(|(earlier, _)| earlier == sent) {
                    return Err(format!("payload type {sent} is translated twice"));
                }
            }
        }
        Ok(Self {
            from_near: snapshot.from_near.clone(),
            from_far: snapshot.from_far.clone(),
        })
    }
}

/// What an answer leaves on the call once it was presented: the translation between the parties, and
/// the near party's codec and event numbers.
///
/// `changes` is what the presentation moved. `given` is `(the profile named receiver_formats, the
/// answer is A's to B's re-offer)`. The answer is delivered to the near party unless A answered, and
/// only a near party that was shown the numbers it agreed has stored numbers to settle: without
/// `receiver_formats` they are what they always were.
pub(super) fn settle_answer_numbers(
    changes: &[(u8, u8)],
    (formats_given, reversed): (bool, bool),
    (codec, event): (Option<CodecSpec>, Option<TelephoneEvent>),
    (answered_event, transcoding): (Option<TelephoneEvent>, bool),
) -> (PayloadTypeMap, Option<CodecSpec>, Option<TelephoneEvent>) {
    if reversed {
        let map = PayloadTypeMap::from_presentation(Party::Far, changes);
        return (map, codec, event);
    }
    let map = PayloadTypeMap::from_presentation(Party::Near, changes);
    if !formats_given {
        return (map, codec, event);
    }
    let (codec, event) = map.settle_near(codec, event, answered_event, transcoding);
    (map, codec, event)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The caller (near) holds the event on 101; the phone (far) was shown 96 for it.
    fn event_96_to_101() -> PayloadTypeMap {
        PayloadTypeMap::from_presentation(Party::Near, &[(96, 101)])
    }

    #[test]
    fn a_presentation_that_moved_nothing_is_an_identity_map() {
        let map = PayloadTypeMap::from_presentation(Party::Far, &[]);
        assert!(map.is_identity());
        assert_eq!(map, PayloadTypeMap::default());
        assert_eq!(map.translate(Party::Near, 96), 96);
    }

    #[test]
    fn a_caller_and_a_far_party_on_other_numbers_translate_each_way() {
        // The caller sends audio 0 and events on 101 and is sent 0 and 105; the far party uses 0 and 96.
        let map =
            PayloadTypeMap::between_caller_and_far((0, Some(101)), (0, Some(105)), (0, Some(96)));
        assert_eq!(map.translate(Party::Near, 101), 96);
        assert_eq!(map.translate(Party::Far, 96), 105);
        assert_eq!(
            map.translate(Party::Near, 0),
            0,
            "audio agrees, so nothing moves"
        );
        assert_eq!(map.translate(Party::Far, 0), 0);
    }

    #[test]
    fn a_caller_and_a_far_party_on_the_same_numbers_translate_nothing() {
        let map =
            PayloadTypeMap::between_caller_and_far((0, Some(101)), (0, Some(101)), (0, Some(101)));
        assert!(map.is_identity());
        // A far party that answered no event stream leaves the caller's events untranslated.
        let none =
            PayloadTypeMap::between_caller_and_far((0, Some(101)), (0, Some(105)), (0, None));
        assert!(none.is_identity());
    }

    #[test]
    fn a_format_translates_in_both_directions() {
        // The far party's SDP carried the event on 96; the near party was shown 101.
        let map = event_96_to_101();
        assert!(!map.is_identity());
        assert_eq!(
            map.translate(Party::Far, 96),
            101,
            "far sends 96, near expects 101"
        );
        assert_eq!(
            map.translate(Party::Near, 101),
            96,
            "near sends 101, far expects 96"
        );
    }

    #[test]
    fn a_number_the_map_does_not_hold_passes_through_on_both_sides() {
        let map = event_96_to_101();
        for number in [0, 8, 97, 100] {
            assert_eq!(map.translate(Party::Near, number), number);
            assert_eq!(map.translate(Party::Far, number), number);
        }
        // The near party's 96 is not the far party's: only 101 maps back.
        assert_eq!(map.translate(Party::Near, 96), 96);
    }

    #[test]
    fn two_formats_that_swapped_numbers_translate_by_format() {
        // The far SDP had AMR-WB on 101 and the event on 96; the near party agreed the reverse.
        let map = PayloadTypeMap::from_presentation(Party::Near, &[(101, 96), (96, 101)]);
        assert_eq!(map.translate(Party::Far, 101), 96);
        assert_eq!(map.translate(Party::Far, 96), 101);
        assert_eq!(map.translate(Party::Near, 96), 101);
        assert_eq!(map.translate(Party::Near, 101), 96);
    }

    #[test]
    fn the_receiver_on_the_far_side_reads_the_other_way_round() {
        let map = PayloadTypeMap::from_presentation(Party::Far, &[(96, 101)]);
        assert_eq!(map.translate(Party::Near, 96), 101);
        assert_eq!(map.translate(Party::Far, 101), 96);
    }

    #[test]
    fn a_checkpoint_carries_the_map_and_restores_it() {
        let map = PayloadTypeMap::from_presentation(Party::Near, &[(101, 96), (96, 101)]);
        let restored = PayloadTypeMap::restore(&map.snapshot()).unwrap();
        assert_eq!(restored, map);
        assert!(PayloadTypeMap::default().snapshot().is_empty());
    }

    #[test]
    fn a_checkpoint_that_is_not_a_payload_type_table_is_refused() {
        let above = PayloadTypeMapSnapshot {
            from_near: vec![(96, 200)],
            from_far: vec![],
        };
        assert!(PayloadTypeMap::restore(&above).is_err());
        let twice = PayloadTypeMapSnapshot {
            from_near: vec![(96, 101), (96, 102)],
            from_far: vec![],
        };
        assert!(PayloadTypeMap::restore(&twice).is_err());
    }

    #[test]
    fn the_stored_codec_and_relayed_event_carry_the_numbers_the_near_party_was_shown() {
        // B answered AMR-WB on 100 and the event on 96; A agreed 104 and 101.
        let map = PayloadTypeMap::from_presentation(Party::Near, &[(100, 104), (96, 101)]);
        let codec = CodecSpec::new(100, "AMR-WB", 16000, 1, 20);
        let offered = TelephoneEvent {
            payload_type: 105,
            clock_rate_hz: 16000,
        };
        let answered = TelephoneEvent {
            payload_type: 96,
            clock_rate_hz: 16000,
        };
        let (codec, event) = map.settle_near(Some(codec), Some(offered), Some(answered), false);
        assert_eq!(codec.map(|spec| spec.payload_type), Some(104));
        assert_eq!(
            event,
            Some(TelephoneEvent {
                payload_type: 101,
                clock_rate_hz: 16000
            })
        );
    }

    #[test]
    fn an_answer_without_receiver_formats_keeps_the_stored_numbers() {
        let codec = CodecSpec::new(100, "AMR-WB", 16000, 1, 20);
        let event = TelephoneEvent {
            payload_type: 105,
            clock_rate_hz: 16000,
        };
        let answered = TelephoneEvent {
            payload_type: 96,
            clock_rate_hz: 16000,
        };
        let (map, kept_codec, kept_event) = settle_answer_numbers(
            &[],
            (false, false),
            (Some(codec.clone()), Some(event)),
            (Some(answered), false),
        );
        assert!(map.is_identity());
        assert_eq!(kept_codec, Some(codec));
        assert_eq!(kept_event, Some(event));
    }

    #[test]
    fn an_answer_to_a_reoffer_from_the_far_party_maps_toward_the_far_party() {
        let (map, codec, event) =
            settle_answer_numbers(&[(96, 101)], (true, true), (None, None), (None, false));
        assert_eq!(map.translate(Party::Near, 96), 101);
        assert_eq!((codec, event), (None, None));
    }

    #[test]
    fn a_transcoded_event_is_keyed_by_the_number_the_presentation_was_built_from() {
        let map = PayloadTypeMap::from_presentation(Party::Near, &[(105, 101)]);
        let stored = TelephoneEvent {
            payload_type: 105,
            clock_rate_hz: 16000,
        };
        let (_, event) = map.settle_near(None, Some(stored), None, true);
        assert_eq!(event.map(|event| event.payload_type), Some(101));
    }
}
