//! Per-call pcap capture into the engine's spool ([`siphon_rtp_proto::capture`]): what a request
//! must satisfy before anything is allocated.
//!
//! The node-level checks (the node has a spool, the request fits its audio ceiling) live with the
//! engine, which holds the node's settings ([`crate::engine`]); what is checked here depends on the
//! request alone.

use siphon_rtp_proto::ProfileFlags;

/// Check the capture request a profile carries, before anything is allocated. Run from
/// [`crate::media_pipeline::validate_profile`], so every entry point that sets up a call checks it.
///
/// # Errors
/// The reason string, ready to return as a `CmdResult::Error`.
pub(crate) fn validate_capture_request(profile: &ProfileFlags) -> Result<(), String> {
    let Some(capture) = profile.capture.as_ref() else {
        return Ok(());
    };
    siphon_rtp_proto::validate_capture_name(&capture.name)
        .map_err(|error| format!("capture: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use siphon_rtp_proto::{CaptureCoverage, CapturePayloadPolicy, CaptureRequest};

    fn with_capture(name: &str) -> ProfileFlags {
        ProfileFlags {
            capture: Some(CaptureRequest {
                name: name.to_string(),
                payload: CapturePayloadPolicy::default(),
                coverage: CaptureCoverage::default(),
            }),
            ..ProfileFlags::default()
        }
    }

    #[test]
    fn a_profile_without_a_capture_passes() {
        assert_eq!(validate_capture_request(&ProfileFlags::default()), Ok(()));
    }

    #[test]
    fn a_profile_with_a_safe_name_passes() {
        assert_eq!(validate_capture_request(&with_capture("c1")), Ok(()));
    }

    #[test]
    fn a_name_that_is_not_a_safe_file_name_part_is_refused_for_that() {
        let reason = validate_capture_request(&with_capture("../c1")).expect_err("refused");
        assert!(
            reason.starts_with("capture: capture name may only hold"),
            "{reason}"
        );
    }

    #[test]
    fn the_offer_profile_check_runs_it() {
        let reason =
            crate::media_pipeline::validate_profile(&with_capture("a/b")).expect_err("refused");
        assert!(reason.starts_with("capture:"), "{reason}");
    }
}
