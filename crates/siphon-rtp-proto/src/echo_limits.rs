//! The bounds of the echo canceller's search window and tail, exported so a controller refuses an
//! out-of-range value once at config load instead of per offer.

#[cfg(doc)]
use crate::ProfileFlags;

/// Smallest [`ProfileFlags::echo_delay_search_ms`] the engine accepts as a **search window**, in
/// milliseconds. The floor keeps a request from rounding to a degenerate range.
///
/// Exported because the bound is enforced in two places — the engine refuses an out-of-range value
/// per offer, and a controller wants to refuse it once at config load, where the operator can still
/// see it. Restating the number on the controller side is what put a range in siphon's config
/// validator that the engine did not accept, so a profile could load, register and report healthy
/// and then fail every call. Read these rather than copying the digits.
pub const ECHO_DELAY_SEARCH_MS_MIN: u32 = 16;
/// Largest [`ProfileFlags::echo_delay_search_ms`] the engine accepts as a **search window**, in
/// milliseconds — the widest any supported media rate can express. See
/// [`ECHO_DELAY_SEARCH_MS_MIN`].
pub const ECHO_DELAY_SEARCH_MS_MAX: u32 = 1_000;
/// Smallest [`ProfileFlags::echo_delay_search_ms`] the engine accepts as a **tail length**, i.e.
/// with [`ProfileFlags::echo_long_tail`] set. See [`ECHO_LONG_TAIL_MS_MAX`].
pub const ECHO_LONG_TAIL_MS_MIN: u32 = 16;
/// Largest [`ProfileFlags::echo_delay_search_ms`] the engine accepts as a **tail length**, i.e. with
/// [`ProfileFlags::echo_long_tail`] set, in milliseconds.
///
/// Kept as its own constant even though it currently equals [`ECHO_DELAY_SEARCH_MS_MAX`], because
/// the two bound different things — a window the estimator scans versus a filter the leg pays for
/// every frame — and they have already moved independently once. The tail ceiling was 512 ms while
/// the window ceiling was 1000, which is exactly the gap a controller validating both against one
/// hardcoded range fell into. Collapsing them into a single constant now would rebuild that.
pub const ECHO_LONG_TAIL_MS_MAX: u32 = 1_000;

/// A floor at or above its ceiling would accept nothing, and both consumers format the pair into an
/// error string that would then read as an empty range. Asserted rather than tested, so it stops the
/// build instead of a call.
const _: () = assert!(ECHO_DELAY_SEARCH_MS_MIN < ECHO_DELAY_SEARCH_MS_MAX);
/// See the assert above.
const _: () = assert!(ECHO_LONG_TAIL_MS_MIN < ECHO_LONG_TAIL_MS_MAX);
