//! The UDP backend's microsecond clock: the logical tick clock for tests, a real monotonic clock for
//! the daemon. RFC 3550 §6.4.1 interarrival jitter, DLSR and an SR's NTP/RTP pairing all need real
//! microseconds; the logical clock moves once a second.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::{Inner, UdpLoopbackDatapath};

/// A source of microseconds on a clock that never runs backwards, for RTCP and arrival stamps: see
/// [`UdpLoopbackDatapath::with_micros_source`].
pub type MicrosSource = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Where a backend's microsecond clock ([`crate::Datapath::now_micros`], `RxPacket::arrival`) comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicrosecondClock {
    /// The logical tick clock times 20 ms: deterministic and `Instant`-free, the default for tests.
    Logical,
    /// A real monotonic clock, as the daemon runs.
    Monotonic,
}

impl Inner {
    /// The microsecond reading: the injected source when there is one, else the logical tick clock
    /// times 20 ms. One atomic load and no allocation.
    pub(super) fn micros(&self) -> u64 {
        match self.micros_source.get() {
            Some(source) => source(),
            None => self.clock.load(Ordering::Relaxed).saturating_mul(20_000),
        }
    }
}

impl UdpLoopbackDatapath {
    /// Take the microsecond clock ([`crate::Datapath::now_micros`] and every `RxPacket::arrival`) from
    /// `source` instead of the logical tick clock. Set before the first endpoint; a second call is
    /// ignored. The tick clock ([`crate::Datapath::now_ticks`], [`advance_clock`](Self::advance_clock))
    /// stays logical. Tests inject a scripted source, so no test sleeps.
    #[must_use]
    pub fn with_micros_source(self, source: MicrosSource) -> Self {
        // A second call keeps the first source: the clock must not change under a running stream.
        let _ = self.inner.micros_source.set(source);
        self
    }

    /// [`with_micros_source`](Self::with_micros_source) over `CLOCK_MONOTONIC` microseconds since
    /// this call, as the XDP backend counts. The daemon's clock.
    #[must_use]
    pub fn with_monotonic_micros(self) -> Self {
        let origin = std::time::Instant::now();
        self.with_micros_source(Arc::new(move || {
            u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX)
        }))
    }

    /// Which clock the microsecond readings come from.
    #[must_use]
    pub fn microsecond_clock(&self) -> MicrosecondClock {
        if self.inner.micros_source.get().is_some() {
            MicrosecondClock::Monotonic
        } else {
            MicrosecondClock::Logical
        }
    }
}
