//! Closing a removed endpoint's socket before `remove_endpoint` returns, so a range port is
//! re-bindable at once.

use std::sync::Arc;

use super::MediaSocket;

/// How long a removed endpoint waits for a send still holding its socket before it lets go anyway.
const SOCKET_CLOSE_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// Close `socket` once nothing else holds it: the OS socket, and with it a range port, is released
/// only when its last `Arc` drops, and a send in flight holds one for as long as it runs — `send` and
/// the stream-frame path across their `emit`, a relay thread through the upgrade of its route's weak
/// reference (`receive`'s forward arm). Each is a single non-blocking send, so the wait is
/// microseconds, but a thread descheduled mid-send under load stretches it to milliseconds, and the
/// removal's promise (the port is re-bindable on return) must not depend on that.
///
/// [`Arc::try_unwrap`] is the check and the claim in one step: it succeeds only when ours is the last
/// reference, and from then on no route can upgrade its weak one. No per-packet path is touched; the
/// cost is the removal's own, off the relay. Bounded by [`SOCKET_CLOSE_WAIT`] so a holder that never
/// lets go (a send blocked on a full buffer) delays the removal, never wedges it: past the bound the
/// socket closes when that holder does, as it always did.
pub(super) async fn close_when_unshared(mut socket: Arc<MediaSocket>) {
    let deadline = tokio::time::Instant::now() + SOCKET_CLOSE_WAIT;
    loop {
        match Arc::try_unwrap(socket) {
            Ok(unshared) => {
                drop(unshared);
                return;
            }
            Err(shared) => {
                if tokio::time::Instant::now() >= deadline {
                    tracing::debug!(
                        "a send still holds a removed endpoint's socket; it closes when that send ends"
                    );
                    return;
                }
                socket = shared;
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }
    }
}
