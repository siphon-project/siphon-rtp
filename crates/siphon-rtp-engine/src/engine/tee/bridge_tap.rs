//! Taking a crypto-bridged call's plaintext taps off again, wherever they are now.
//!
//! A tee or a decoded recording on a crypto bridge puts a tap on each bridge flow it decodes, and
//! spawns a decoder that ends only once every sender of its tap is gone. The tap does not stay put:
//! holding the call in the decoding actor (a WS split, `hold_in_userspace`) moves each flow's taps
//! into the actor (`DtlsBridge::hold`, `SrtpBridge::hold`), and releasing it moves them back. A
//! removal that asked only the bridge found nothing while the call was held, and the wait for the
//! decoder then never ended: a `delete` never answered, and the call's actor, bridge state and
//! sockets were never released. So the removal goes to both places, and the wait is bounded.

use std::time::Duration;

use siphon_rtp_datapath::Datapath;

use crate::media_pipeline::{ConfirmError, MediaControl};

use super::super::Engine;
use super::BridgeTap;

/// How long a removal waits for a tap's decoder to finish once its tap is gone. A decoder drains at
/// most [`super::BRIDGE_TAP_QUEUE`] packets and stops, so it is done well inside this when nothing
/// else holds its tap.
pub(in crate::engine) const TAP_DECODER_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Remove the plaintext taps labelled `tag` from `call_id`, on the bridge and in the media actor,
    /// then wait for each decoder in `taps` to finish, each no longer than
    /// [`TAP_DECODER_CLOSE_TIMEOUT`].
    ///
    /// The actor's removal is confirmed ([`crate::media_pipeline::MediaRegistry::control_confirmed`])
    /// rather than sent with `try_send`, which can lose it on a full mailbox and leave the tap live.
    pub(in crate::engine) async fn remove_bridge_taps(
        &self,
        call_id: &str,
        tag: &str,
        taps: Vec<BridgeTap>,
    ) {
        if taps.is_empty() {
            return;
        }
        for (endpoint, _) in &taps {
            self.bridge.remove_plain_tap(*endpoint, tag);
        }
        self.remove_held_plain_tap(call_id, tag).await;
        for (_, task) in taps {
            settle_tap_decoder(task, call_id, tag).await;
        }
    }

    /// Remove the plaintext taps labelled `tag` from the call's media actor, where a hold moved
    /// them. Nothing to do when the call has no actor.
    async fn remove_held_plain_tap(&self, call_id: &str, tag: &str) {
        let removal = vec![MediaControl::RemovePlainTap {
            tag: tag.to_string(),
        }];
        match self.media.control_confirmed(call_id, removal).await {
            Ok(()) | Err(ConfirmError::NoActor | ConfirmError::Gone) => {}
            Err(error) => tracing::error!(
                target: "siphon_rtp::media",
                call_id,
                tag,
                %error,
                "the media actor did not confirm the removal of a plaintext tap"
            ),
        }
    }
}

/// Wait for a tap's decoder, but not past [`TAP_DECODER_CLOSE_TIMEOUT`]. Past it something still
/// holds the tap's sender, and the decoder is aborted: that drops its sink, so the recording or tee
/// it fed can still close, and the teardown goes on. Never silent: the abort is an error, because
/// the decoder's last audio is lost and a sender was left where the removal did not reach.
async fn settle_tap_decoder(mut task: tokio::task::JoinHandle<()>, call_id: &str, tag: &str) {
    if tokio::time::timeout(TAP_DECODER_CLOSE_TIMEOUT, &mut task)
        .await
        .is_ok()
    {
        return;
    }
    task.abort();
    tracing::error!(
        target: "siphon_rtp::media",
        call_id,
        tag,
        "a bridged tap's decoder was still fed after its tap was removed; aborted it"
    );
    // Cancellation lands at the decoder's next await, which is its receive.
    let _ = tokio::time::timeout(TAP_DECODER_CLOSE_TIMEOUT, task).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_decoder_whose_tap_is_gone_is_awaited_to_its_end() {
        let (sender, packets) = flume::bounded::<bytes::Bytes>(1);
        let task = tokio::spawn(async move { while packets.recv_async().await.is_ok() {} });
        drop(sender);
        settle_tap_decoder(task, "call-1", "rec-1").await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_decoder_still_fed_is_aborted_after_the_bound_and_drops_what_it_held() {
        let (sender, packets) = flume::bounded::<bytes::Bytes>(1);
        let (held, sink) = flume::bounded::<()>(1);
        let task = tokio::spawn(async move {
            let _sink = held;
            while packets.recv_async().await.is_ok() {}
        });
        let started = tokio::time::Instant::now();
        settle_tap_decoder(task, "call-1", "rec-1").await;
        assert!(started.elapsed() >= TAP_DECODER_CLOSE_TIMEOUT);
        assert!(
            sink.is_disconnected(),
            "the aborted decoder dropped its sink, so what it fed can close"
        );
        drop(sender);
    }
}
