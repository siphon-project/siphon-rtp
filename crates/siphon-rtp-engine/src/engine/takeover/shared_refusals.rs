//! The refusals a takeover and a join share, checked before a socket is dialled or a flow touched.

use siphon_rtp_datapath::Datapath;

use super::super::Engine;
use super::actor::{
    ECHO_REASON, PAYLOAD_TYPE_MAP_REASON, PRIMARY_SOURCE_REASON, RECORDING_SOURCE_REASON,
    SECONDARY_SOURCE_REASON,
};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The refusals a takeover and a join share for what else holds the call: a multi-source tee or
    /// recording that takes the call as a source, and echo-test mode (which reflects each party to
    /// itself). Every other tap is carried, never refused. Each carries its token first.
    pub(in crate::engine) fn takeover_conflict_refusals(
        &self,
        call_id: &str,
    ) -> Result<(), String> {
        // A multi-source tee takes its sources from any call, two-leg ones included, and holds them.
        if self.is_secondary_tee_source(call_id) {
            return Err(SECONDARY_SOURCE_REASON.to_string());
        }
        if self.is_primary_multi_source_tee(call_id) {
            return Err(PRIMARY_SOURCE_REASON.to_string());
        }
        if self.is_multi_source_recording_source(call_id) {
            return Err(RECORDING_SOURCE_REASON.to_string());
        }
        if self.call_has_payload_type_map(call_id) {
            return Err(PAYLOAD_TYPE_MAP_REASON.to_string());
        }
        // A held call (tees, recordings, SIPREC, pcap, a DTMF block, an interception) is taken over
        // like any other: every tap stays on the actor and keeps running (see the module docs).
        // Echo is the one hold that contradicts a takeover, whose isolation it would reflect around.
        if self.call_is_in_echo(call_id) {
            return Err(ECHO_REASON.to_string());
        }
        Ok(())
    }

    /// The refusals a takeover and a join share for the streams the call carries beside its audio: a
    /// video, RFC 4103 text or T.38 stream would keep running between the parties, and a call pinned
    /// to opaque relay cannot be decoded for a bot.
    pub(in crate::engine) fn stream_shape_refusal(&self, call_id: &str) -> Result<(), String> {
        let (fax_passthrough, text, image, video) = self
            .owned_call_internal(call_id, |call| {
                (
                    call.fax_passthrough,
                    call.near.text.is_some() || call.far.is_some_and(|far| far.text.is_some()),
                    call.near.image.is_some() || call.far.is_some_and(|far| far.image.is_some()),
                    call.near.video.is_some()
                        || call.far.is_some_and(|far| far.video.is_some())
                        || !call.video.flows.is_empty()
                        || !call.video.bridged.is_empty(),
                )
            })
            .ok_or_else(|| "call no longer exists".to_string())?;
        if video {
            return Err(
                "ws-takeover-bundled-video: the call carries a video stream (separate or bundled), \
                 which a takeover of the audio would leave running between the parties; take over a \
                 call without video"
                    .to_string(),
            );
        }
        if text {
            return Err(
                "ws-takeover-text: the call carries an RFC 4103 real-time text stream, which a \
                 takeover of the audio would leave running between the parties"
                    .to_string(),
            );
        }
        if image {
            return Err(
                "ws-takeover-fax-passthrough: the call carries a T.38 fax stream, which a takeover \
                 of the audio would leave running between the parties"
                    .to_string(),
            );
        }
        if fax_passthrough {
            return Err(
                "ws-takeover-fax-passthrough: the call is pinned to opaque relay, so its audio \
                 cannot be decoded for a bot"
                    .to_string(),
            );
        }
        Ok(())
    }
}
