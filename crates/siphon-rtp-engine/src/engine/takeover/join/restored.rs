//! A joined bot across a checkpoint (HA).
//!
//! The checkpoint of a joined call is the plain two-party call: the bot's WebSocket is not
//! replicable, so nothing about it is in the record but a marker of its mode
//! ([`crate::ha::JoinMarker`]). The active node's bot keeps running, on a call that is still the
//! joined call there, until that node goes away (its transport ends with the process, or the
//! controller detaches it). The standby restores the two parties with no bot, and tells the
//! controller once, with `ws_bridge_ended` (`restored`) stamped with the mode, that the bot it joined
//! is not on the restored call.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{Event, WsBridgeEndReason};

use crate::ha::JoinMarker;

use super::super::super::{ClientId, Engine};
use super::JoinPhase;

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The marker a checkpoint of `call_id` carries: the mode of the bot on it now, if one is live.
    /// A join that is attaching has not been announced and one that is ending is already going, so
    /// neither is part of the call the standby is told about.
    pub(in crate::engine) fn join_marker(&self, call_id: &str) -> Option<JoinMarker> {
        self.ws_joins
            .get(call_id)
            .filter(|join| *join.phase.borrow() == JoinPhase::Live)
            .map(|join| JoinMarker {
                mode: join.mode,
                whisper_to: join.whisper_to,
            })
    }

    /// A call restored from a snapshot that carried a [`JoinMarker`]: report once to `client` that the
    /// bot is not on it. The restored call has no join registered, so there is nothing to detach and
    /// a later `detach_ws_bridge` finds none; the controller attaches a bot again if it wants one.
    pub(in crate::engine) fn announce_restored_join(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        marker: JoinMarker,
    ) {
        let stream_id = format!("ws-{}", super::super::super::scope::external(call_id));
        self.push_event(
            client,
            Event::ws_bridge_ended(
                call_id.to_string(),
                from_tag.to_string(),
                stream_id,
                WsBridgeEndReason::Restored,
                None,
            )
            .with_ws_bridge_mode(marker.mode, marker.whisper_to),
        );
        self.pump_all_events();
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            mode = ?marker.mode,
            "a call restored from a checkpoint taken with a joined bot has no bot"
        );
    }
}
