//! The pipeline an answer installs for a call with DTLS-SRTP on **both** legs
//! (`PipelineKind::DtlsBothMedia`): two WebRTC endpoints calling each other, each the engine's own
//! DTLS peer (RFC 5764 §3: one association per leg, on that leg's multiplexed port).

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, Event};

use crate::dtls_bridge::{KeyedParty, PipelineTarget};

use super::super::negotiate::build_transcode_pair;
use super::super::{boxed_error_result, Engine};
use super::AnswerWiring;

const CONTEXT: &str = "DTLS-SRTP on both legs";

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// [`Self::install_dtls_offerer_media`] and [`Self::install_dtls_media`] on one call: the bridge
    /// runs A's association on A's endpoint, in the role the engine answered A with against the
    /// fingerprint A offered, and B's on B's endpoint, in the role B's answer left the engine against
    /// the fingerprint B answered (RFC 5763 §5: each handshake is authenticated against its own
    /// party's certificate, never the other's). Both keep the RFC 7983 demux on their endpoint and
    /// hand media to one [`crate::media_pipeline::MediaCall`] actor still encrypted, which holds both
    /// parties' legs and decrypts under the sender's and encrypts under the receiver's (RFC 3711).
    ///
    /// The actor is built waiting for both keys: each handshake delivers its own party's leg, and a
    /// direction carries nothing until both of its legs are keyed. Both parties multiplex RTCP (the
    /// offer refuses a DTLS caller that does not, the answer a DTLS callee), so their SRTCP rides
    /// the RTP directions and there is no companion RTCP port.
    ///
    /// A hold carry is not applied: a split, which is what holds a call, is refused on this kind
    /// (`secure-dtls-both-split-unsupported`), so there is never one to carry.
    pub(super) fn install_dtls_both_media(
        &self,
        wiring: &AnswerWiring<'_>,
        owner_events: Option<flume::Sender<Event>>,
    ) -> Result<(), Box<CmdResult>> {
        let AnswerWiring { near, far, .. } = *wiring;
        let Some(certificate) = self.dtls_certificate.clone() else {
            return Err(boxed_error_result(
                CONTEXT,
                &"engine has no DTLS certificate",
            ));
        };
        // `answer` sets this whenever it resolved a terminated DTLS offerer; its absence is an
        // internal invariant, refused rather than keyed against nothing.
        let Some((caller_fingerprint, caller_role, _)) = wiring.near_dtls else {
            return Err(boxed_error_result(
                CONTEXT,
                &"no stored keying for the offerer (internal)",
            ));
        };
        // RFC 5763 §5: B's handshake is authenticated against the fingerprint B answered with.
        let Some(callee_fingerprint) = wiring.info.fingerprint.clone() else {
            return Err(boxed_error_result(
                CONTEXT,
                &"missing a=fingerprint in the answer",
            ));
        };
        let inputs = wiring.transcode_inputs(CONTEXT)?;
        let directions = build_transcode_pair(&wiring.transcode_pair(&inputs)).map_err(
            |(direction, reason)| boxed_error_result(&format!("{CONTEXT} ({direction})"), &reason),
        )?;
        // Both endpoints go to `Redirect`, last, once the actor and both associations own them. The
        // dispatcher checks the bridge first, so each party's datagrams reach its own leg's demux.
        let redirected = [near.rtp.id, far.rtp.id];
        let mut call = wiring
            .media_call(directions)
            .with_caller_secure_pending()
            .with_far_secure_pending();
        // A rebuilt actor on an intercepted call is tapped before it can take its first packet
        // (ETSI TS 103 221-2 §5.2).
        self.pretap_relay(wiring.call_id, &mut call);
        let mut caller_plan = wiring.offerer_dtls_call_plan(
            inputs.a_rtp,
            certificate.clone(),
            caller_fingerprint,
            caller_role,
            self.datapath.watch_ice_validated(near.rtp.id),
        );
        let mut callee_plan = wiring.dtls_call_plan(
            inputs.a_rtp,
            certificate,
            callee_fingerprint,
            self.datapath.watch_ice_validated(far.rtp.id),
        );
        // A party whose association this answer replaces has it retired before the new actor exists
        // (a handshake of it still running must not key that actor).
        self.register_dtls_actor(
            wiring,
            &mut [&mut caller_plan, &mut callee_plan],
            call,
            owner_events,
        );
        self.attach_offerer_data_channel(wiring);
        // Each association is kept or registered on its own endpoint. A renegotiation that keeps a
        // party's association re-keys the actor this answer just rebuilt with that party's leg,
        // rather than waiting for a handshake the party will never start again (RFC 8842 §5.5); the
        // other party's association is untouched by it (`DtlsBridge::renegotiate` re-points only
        // the flows of the association it is given).
        // A kept association outlives a failed install below: its keys are the party's, and a
        // retried answer re-attaches them (the party never handshakes again, RFC 8842 §5.5).
        let mut kept = Vec::new();
        for (plan, party) in [
            (caller_plan, KeyedParty::Caller),
            (callee_plan, KeyedParty::Callee),
        ] {
            let kept_here = self.keep_association(&plan);
            let registers = kept_here.is_empty();
            kept.extend(kept_here);
            if registers {
                self.dtls_bridge().register_for_pipeline(
                    plan,
                    PipelineTarget::Call {
                        media: self.media.clone(),
                        call_id: wiring.call_id.to_string(),
                        party,
                    },
                );
            }
        }
        self.redirect_registered(redirected, "install DTLS both-legs redirect", || {
            self.media.deregister(wiring.call_id);
            self.rollback_dtls(wiring, redirected, &kept);
        })
    }
}
