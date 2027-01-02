//! Fax tone detection on a leg's decoded ingress (`ProfileFlags::fax_detection`): CNG and CED
//! ([`siphon_rtp_dsp::FaxToneDetector`]), each reported once as [`Event::FaxDetected`].
//!
//! Armed by [`MediaControl::ArmFaxDetection`](super::MediaControl::ArmFaxDetection) on a
//! single-leg call the engine terminates, after its pipeline is up: the profile never reaches the
//! promotion that builds that pipeline, so the control carries it. The detector reads the same
//! decoded PCM as the beep detector and the forks, before any hold or mute, and never changes it.

use siphon_rtp_dsp::{FaxTone, FaxToneDetector};
use siphon_rtp_proto::{Event, FaxSignal};

use super::{Direction, LegMeta, MediaCall};

/// A direction's armed fax tone detector and what its events carry.
#[derive(Debug)]
pub(super) struct FaxDetection {
    detector: FaxToneDetector,
    /// The call's SIP `Call-ID`, for every event.
    sip_call_id: Option<String>,
}

impl MediaCall {
    /// Arm fax tone detection on the caller's audio. On a single-leg call both directions face the
    /// caller and `a_to_b` is the one that decodes it (its ingress faces A).
    pub(super) fn arm_fax_detection(&mut self, sip_call_id: Option<String>) {
        self.a_to_b.arm_fax_detection(sip_call_id, &self.call_id);
    }
}

impl Direction {
    /// Build the detector at the ingress codec's rate. A rate the analysis does not support (only 8
    /// and 16 kHz are) leaves the leg unwatched, logged, as `beep_detection` does.
    fn arm_fax_detection(&mut self, sip_call_id: Option<String>, call_id: &str) {
        let rate = self.decoder.params().sample_rate_hz;
        match FaxToneDetector::new(rate) {
            Ok(detector) => {
                self.fax_detection = Some(FaxDetection {
                    detector,
                    sip_call_id,
                });
            }
            Err(error) => tracing::warn!(
                target: "siphon_rtp::media",
                %call_id,
                %error,
                sample_rate_hz = rate,
                "fax tone detection requested but unsupported at the codec rate; leaving this leg \
                 unwatched"
            ),
        }
    }

    /// Run the fax tone detector over one decoded ingress frame, and report a tone it hears. Once
    /// both tones are out the detector is dropped, freeing its analysis state.
    pub(super) fn detect_fax_tone(
        &mut self,
        decoded: &[i16],
        leg_meta: LegMeta<'_>,
        events: &mut Vec<Event>,
    ) {
        let Some(detection) = self.fax_detection.as_mut() else {
            return;
        };
        let Some(heard) = detection.detector.process(decoded) else {
            return;
        };
        let signal = match heard.tone {
            FaxTone::Cng => FaxSignal::Cng,
            FaxTone::Ced => FaxSignal::Ced,
        };
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = leg_meta.call_id,
            from_tag = leg_meta.near_tag,
            ?signal,
            frequency_hz = heard.frequency_hz,
            offset_ms = heard.start_offset_ms,
            "fax tone heard on this leg"
        );
        events.push(Event::FaxDetected {
            call_id: leg_meta.call_id.to_string(),
            from_tag: leg_meta.near_tag.to_string(),
            to_tag: leg_meta.far_tag.map(str::to_string),
            sip_call_id: detection.sip_call_id.clone(),
            signal,
            frequency_hz: heard.frequency_hz,
            offset_ms: heard.start_offset_ms,
        });
        if detection.detector.is_spent() {
            self.fax_detection = None;
        }
    }
}
