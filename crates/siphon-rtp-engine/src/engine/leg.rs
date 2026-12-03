//! Constructors of [`Leg`], the engine's record of one party of a call.

use siphon_rtp_datapath::{Endpoint, EndpointId};

use crate::sdp::EngineMedia;

use super::Leg;

impl Leg {
    /// A leg with only its audio endpoints and advertised address: no signalled remote, and no text,
    /// fax or floor stream. Struct-update base for the legs that add some of those.
    pub(super) fn audio_only(
        rtp: Endpoint,
        rtcp: Option<Endpoint>,
        advertised_ip: std::net::IpAddr,
    ) -> Self {
        Self {
            rtp,
            rtcp,
            remote_rtp: None,
            remote_rtcp: None,
            advertised_ip,
            text: None,
            text_remote_rtp: None,
            image: None,
            image_remote: None,
            floor: None,
            floor_remote: None,
            floor_format: siphon_rtp_proto::ControlFormat::Mcptt,
            video: None,
            borrowed: false,
        }
    }

    /// The **audio** datapath endpoints this leg owns (RTP + companion RTCP), none for a leg that
    /// borrows its transport. Feeds the per-leg CDR counters and the HA endpoint-role map, which are
    /// audio-only in PR 1 — the text stream's counters and HA restore are deliberately not folded in
    /// here (see [`Leg::all_endpoint_ids`]).
    pub(super) fn endpoint_ids(&self) -> impl Iterator<Item = EndpointId> {
        let borrowed = self.borrowed;
        std::iter::once(self.rtp.id)
            .filter(move |_| !borrowed)
            .chain(self.rtcp.map(|endpoint| endpoint.id))
    }

    /// Every datapath endpoint this leg owns, including the RFC 4103 text stream — for teardown, the
    /// media-timeout sweep, and the call-id index, so text ports are freed and text activity keeps the
    /// call alive. Kept separate from [`Leg::endpoint_ids`] so text is not counted into the audio CDR.
    pub(super) fn all_endpoint_ids(&self) -> impl Iterator<Item = EndpointId> + '_ {
        self.endpoint_ids()
            .chain(self.text.map(|endpoint| endpoint.id))
            .chain(self.image.map(|endpoint| endpoint.id))
            .chain(self.floor.map(|endpoint| endpoint.id))
            .chain(
                self.video
                    .iter()
                    .flat_map(super::call_video::VideoLeg::endpoint_ids),
            )
    }

    /// The engine endpoints this leg presents in SDP: its RTP port, its RTCP port unless muxed, and
    /// the leg's advertised address (the named interface's, which need not be the bound one).
    pub(super) fn engine_media(&self) -> EngineMedia {
        EngineMedia {
            rtp: self.rtp.local_addr,
            rtcp: self.rtcp.map(|endpoint| endpoint.local_addr),
            advertised_ip: self.advertised_ip,
        }
    }
}
