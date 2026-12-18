//! siphon-rtp-media — the media plane.
//!
//! Pure, synchronous, allocation-light building blocks for the slow path: RTP/RTCP packet
//! handling ([`rtp`], [`rtcp`]), and — landing incrementally — jitter buffer/PLC, resampling,
//! the per-leg pipeline, fan-out/fork, the mixer, and the stream bridges. Everything here is
//! NIC-free and unit-testable; the datapath and engine wire it to sockets.
#![forbid(unsafe_code)]

pub mod bridge;
pub mod dtmf;
pub mod echo;
pub mod fanout;
pub mod fork;
pub mod h264;
pub mod ingress;
pub mod jitter;
pub mod leg;
pub mod mixer;
pub mod ogg;
pub mod ogg_opus;
pub mod pcap;
pub mod playback;
pub mod player;
pub mod repacketize;
pub mod rtcp;
pub mod rtcp_translate;
pub mod rtp;
pub mod ssrc_mix;
pub mod t140;
pub mod text_mixer;
pub mod tone;
pub mod translator;
pub mod wav;
