//! What a join carries beside the media itself: the decoded recordings, WebSocket tees, SIPREC raw
//! tees and the DTMF block of each call, which sit on the media actors the join replaces with one
//! relay.
//!
//! A call's decoded recordings are held by the engine (the file, its frame assembler and the layout
//! of what each channel taps), and a recording's sinks are the only strong references to its
//! assembler. The join therefore pins the assemblers before either actor is surrendered and builds the
//! sinks again on the relay before it registers, so they take its first packet: the same file, the
//! same channels, no second header. Once the relay stands the calls are routed to it
//! ([`crate::media_pipeline::MediaRegistry::route_joined`]). The end of the join does the same the
//! other way, on each call's own restored actor.

use siphon_rtp_datapath::Datapath;

use super::super::record::pcm_rate_of;
use super::super::record_call::PinnedRecordings;
use super::super::{Engine, PromotionReason};
use super::plan::LegRead;
use super::taps::Placement;

/// The assemblers of both calls' recordings, held open until the sinks are built again.
pub(in crate::engine) struct PinnedPair {
    _host: Option<PinnedRecordings>,
    _lender: Option<PinnedRecordings>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Hold both calls' decoded recordings open across the hand-over of their media. Drop the result
    /// once the sinks stand again.
    pub(super) fn pin_pair_recordings(&self, host_id: &str, lender_id: &str) -> PinnedPair {
        PinnedPair {
            _host: self.pin_call_recordings(host_id, true),
            _lender: self.pin_call_recordings(lender_id, true),
        }
    }

    /// Where each call's attachments sit on the relay about to stand (see [`Placement`]): the
    /// host's leg is the relay's party A, the lender's party B. An error (a codec with no PCM rate)
    /// is settled before anything is stopped.
    pub(super) fn join_placements(
        &self,
        host: &LegRead,
        lent: &LegRead,
    ) -> Result<(Placement, Placement), String> {
        let host_rate = pcm_rate_of(&host.seat.codec)?;
        let lent_rate = pcm_rate_of(&lent.seat.codec)?;
        let host_placement = if host.seat.single_leg {
            Placement::single(true, host_rate)
        } else {
            Placement::two_party_host(host.kept_is_caller, host_rate, lent_rate)
        };
        Ok((host_placement, Placement::single(false, lent_rate)))
    }

    /// The pcap captures of both calls as the taps of the relay about to stand: the host's kept leg is
    /// party A, the lender's party B, each feeding its own call's file (see `capture_session/joined.rs`).
    pub(super) fn relay_capture_of_join(
        &self,
        host: &LegRead,
        lent: &LegRead,
    ) -> Option<crate::media_pipeline::ActorCapture> {
        use crate::media_pipeline::Party as RelayParty;
        // A single-leg host's one party is A; a two-party host's is the one it keeps.
        let host_party = if host.seat.single_leg || host.kept_is_caller {
            RelayParty::A
        } else {
            RelayParty::B
        };
        self.join_relay_capture(
            (
                &host.call_id,
                host_party,
                host.seat.leg.rtp.id,
                host.seat.leg.rtp.local_addr,
            ),
            (
                &lent.call_id,
                lent.seat.leg.rtp.id,
                lent.seat.leg.rtp.local_addr,
            ),
        )
    }

    /// Route both calls' attachment controls to the relay and note what each call carries. Run once
    /// the join is recorded, with the claim held. `host_blocked` / `lender_blocked` say whose DTMF
    /// block the relay was built with.
    pub(super) fn route_into_join(
        &self,
        host_id: &str,
        lender_id: &str,
        (host_blocked, lender_blocked): (bool, bool),
        host_kept_is_caller: Option<bool>,
    ) {
        // A two-party host is one leg now: its attachments are restated as the collapsed call's.
        if let Some(kept_is_caller) = host_kept_is_caller {
            self.restate_recordings_after_collapse(host_id, kept_is_caller);
            self.restate_tees_after_collapse(host_id, kept_is_caller);
            self.restate_subscriptions_after_collapse(host_id, kept_is_caller);
        }
        // Party A is the host's leg, party B the lender's.
        self.media.route_joined(host_id, host_id, true);
        self.media.route_joined(lender_id, host_id, false);
        for (call_id, blocked) in [(host_id, host_blocked), (lender_id, lender_blocked)] {
            // The record of the join cleared the host's holds: the call says what it carries again.
            if let Some(mut call) = self.calls.get_mut(call_id) {
                if blocked {
                    call.promotion_reasons.insert(PromotionReason::DtmfBlock);
                }
                if self.has_actor_recording(call_id) {
                    call.promotion_reasons
                        .insert(PromotionReason::AudioRecording);
                }
                if self.has_live_tee(call_id) {
                    call.promotion_reasons.insert(PromotionReason::WsTee);
                }
                if self.is_capturing(call_id) {
                    call.promotion_reasons.insert(PromotionReason::Capture);
                }
            }
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// What the relay-only actor of a restored two-party host starts with (`blocked`: party A, then
    /// B): the kept leg's gate, learned latch and destination, each party's DTMF block, and its
    /// recordings, tees, SIPREC raw tees and pcap capture. Taken by the promotion before the actor
    /// registers, so no telephone-event crosses unblocked and no audio crosses unheard or uncaptured.
    /// `false` when the call's capture cannot be put on it: nothing is carried then, and the caller
    /// reports the host stopped.
    pub(super) async fn carry_relay_restore(
        &self,
        call_id: &str,
        host: &super::restore::HeldLeg<'_>,
        blocked: [bool; 2],
    ) -> bool {
        // The capture's taps, in the host's own two-party terms, on the same files.
        let capture = if self.is_capturing(call_id) {
            match self.capture_to_carry(call_id).await {
                Some(capture) => Some(capture),
                None => return false,
            }
        } else {
            None
        };
        #[cfg(test)]
        if capture.is_some() && self.join_pause.take_capture_restore_fault() {
            return false;
        }
        // The host's own attachments, in its own two-party terms (the actor is the relay it had).
        let mut sinks = self.recording_sinks_to_carry(call_id).await;
        let (tee_sinks, raw_tees) = self.native_tee_taps(call_id).await;
        sinks.extend(tee_sinks);
        self.join_carry.insert(
            call_id.to_string(),
            super::unjoin::CarriedIngress {
                endpoint: host.read.seat.leg.rtp.id,
                gate: host.taken.gate,
                latch: host.taken.latch.clone(),
                destination: host.remote,
                dtmf_blocked: blocked[0],
                peer_dtmf_blocked: blocked[1],
                sinks: std::sync::Mutex::new(sinks),
                raw_tees,
                capture: std::sync::Mutex::new(capture),
            },
        );
        true
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// A recording's file, once opened, for a call that answered the verb on its join's claim
    /// (`on_join_claim`): the open can take a while, and the end of a call forces its join to end
    /// whatever holds the claim, so a recording asked for on a join that is gone is refused and its
    /// file removed, never registered on a pipeline the claim did not cover.
    pub(in crate::engine) async fn file_of_live_join(
        &self,
        call_id: &str,
        on_join_claim: bool,
        path: &std::path::Path,
        file: tokio::fs::File,
    ) -> Result<tokio::fs::File, String> {
        if !on_join_claim || self.joins.peer_of(call_id).is_some() {
            return Ok(file);
        }
        drop(file);
        if let Err(error) = tokio::fs::remove_file(path).await {
            tracing::warn!(target: "siphon_rtp::media", call_id, %error, path = %path.display(), "could not remove the file of a refused recording");
        }
        Err("call-joined: the join ended while the recording was being started; retry".to_string())
    }
}
