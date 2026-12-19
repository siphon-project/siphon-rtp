//! Per-call pcap capture into the engine's spool ([`siphon_rtp_proto::capture`]).
//!
//! This build checks a capture request and then refuses it: the spool writer is not in it yet. A
//! controller that asks for a capture gets an error naming why, never an accepted call whose file
//! silently never appears.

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
        .map_err(|error| format!("capture: {error}"))?;
    Err("capture: this engine build does not write a pcap spool".to_string())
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
    fn a_capture_request_is_refused_rather_than_ignored() {
        let reason = validate_capture_request(&with_capture("c1")).expect_err("refused");
        assert!(reason.contains("does not write a pcap spool"), "{reason}");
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
            crate::media_pipeline::validate_profile(&with_capture("c1")).expect_err("refused");
        assert!(reason.starts_with("capture:"), "{reason}");
    }
}
