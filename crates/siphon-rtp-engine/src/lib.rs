//! siphon-rtp-engine — the media engine daemon library.
//!
//! The JSON-over-TCP control front-end ([`server`]), the session [`Engine`] that turns control
//! verbs into datapath relay flows, and a minimal SDP rewrite ([`sdp`]). The engine is generic over
//! [`siphon_rtp_datapath::Datapath`], so the same control logic drives the UDP-loopback backend and
//! the XDP/AF_XDP kernel fast path over identical wiring.
//!
//! The reusable daemon runtime lives in [`daemon`]: [`run_with_datapath`] drives every post-datapath
//! subsystem (control server, TURN, redirect dispatcher, sweeper, metrics/HEP/NG, graceful drain)
//! over **any** [`siphon_rtp_datapath::Datapath`] backend. The default UDP-only `siphon-rtp` binary
//! builds the loopback backend and calls it; the separate `siphon-rtp-xdp-daemon` binary (in the
//! excluded `crates/siphon-rtp-xdp` workspace) probes/attaches the kernel datapath and calls the same
//! runner. The engine crate itself **never** depends on the XDP crate — the kernel path lives above
//! it, so the stable workspace and `cargo test` never touch nightly/eBPF.
#![forbid(unsafe_code)]

pub mod app_events;
pub mod call_floor;
mod capture;
pub mod cluster;
pub mod conference;
pub mod config;
mod control_secret;
pub mod daemon;
pub mod data_channel_metrics;
pub mod data_channel_settings;
pub mod data_events;
pub mod dtls_bridge;
mod dtls_session;
pub mod egress_track;
pub mod engine;
pub mod fax_terminal;
pub mod floor_channel;
pub mod floor_srtcp;
pub mod forward;
pub mod ha;
pub mod healthcheck;
pub mod hep_export;
pub mod ice;
pub mod ingress;
pub mod interface;
pub mod leg_traffic;
mod mailbox;
pub mod media_endpoints;
pub mod media_fetch;
pub mod media_pipeline;
pub mod metrics;
mod payload_type_retag;
pub mod pcap_spool;
pub mod plain_tap;
pub mod prompt_cache;
pub mod recording;
mod reply_latch;
pub mod rtcp_relay;
pub mod sdp;
mod seat_gate;
pub mod server;
pub mod shutdown;
pub mod srtcp_ledger;
pub mod srtp_bridge;
pub mod text_pipeline;
pub mod turn_client_settings;
pub mod turn_limits;
pub mod turn_server;
pub mod udptl_pipeline;
pub mod video_injector;
pub mod ws_bridge;
pub mod ws_x3;
pub mod x3;

pub use daemon::{run_with_datapath, EngineArgs, RunConfig};
pub use engine::{ClientGeneration, ClientId, ControllerAttachError, ControllerAttachment, Engine};
pub use interface::{Interface, InterfaceAddress, InterfaceEntry, InterfaceTable};
pub use metrics::Metrics;
