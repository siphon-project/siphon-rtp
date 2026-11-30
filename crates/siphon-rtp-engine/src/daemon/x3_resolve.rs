//! Resolving the lawful-interception (X3) delivery configuration from the CLI and the config file.

use std::time::Duration;

use super::{resolve_optional, EngineArgs};
use crate::config::FileConfig;

/// Resolve the lawful-interception (ETSI TS 103 221-2 X3) delivery configuration from the CLI args
/// and the config file, CLI winning.
///
/// Returns `None` unless **all three** PEM paths are present. A node with, say, a client certificate
/// but no CA is treated as unprovisioned rather than half-provisioned, because the alternative is
/// accepting a warrant onto a delivery connection that can never complete a handshake — an
/// interception that looks wired and delivers nothing.
///
/// The two identity strings default to empty (the attributes are still emitted, carrying no value)
/// and the buffer depth and keepalive to [`crate::x3::X3Config::default`].
pub(super) fn resolve_x3(args: &EngineArgs, file: &FileConfig) -> Option<crate::x3::X3Config> {
    let defaults = crate::x3::X3Config::default();
    let client_cert = resolve_optional(args.x3_client_cert.clone(), file.x3_client_cert.clone())?;
    let client_key = resolve_optional(args.x3_client_key.clone(), file.x3_client_key.clone())?;
    let ca = resolve_optional(args.x3_ca.clone(), file.x3_ca.clone())?;
    Some(crate::x3::X3Config {
        client_cert,
        client_key,
        ca,
        network_function_id: resolve_optional(
            args.x3_network_function_id.clone(),
            file.x3_network_function_id.clone(),
        )
        .unwrap_or_default(),
        interception_point_id: resolve_optional(
            args.x3_interception_point_id.clone(),
            file.x3_interception_point_id.clone(),
        )
        .unwrap_or_default(),
        buffer_packets: resolve_optional(args.x3_buffer_packets, file.x3_buffer_packets)
            .unwrap_or(defaults.buffer_packets),
        keepalive: resolve_optional(args.x3_keepalive_secs, file.x3_keepalive_secs)
            .map_or(defaults.keepalive, Duration::from_secs),
    })
}
