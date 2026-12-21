//! Fan-out: one decoded PCM stream feeding many [`MediaSink`]s.
//!
//! The tap sits post-decode (pre per-direction processing), so a single decode drives every
//! consumer: a WAV/object-storage recorder, a WS bridge, an RTP fork leg, a mixer bus. This is
//! the media side of call recording and SIPREC forking — add a sink, not a new code path.

/// A consumer of decoded PCM frames.
pub trait MediaSink: Send {
    /// Receive one decoded PCM frame (native rate, mono unless the sink negotiated otherwise).
    fn write_pcm(&mut self, pcm: &[i16]);

    /// One frame of the stream could not be decoded, so no PCM arrives for it. The default ignores
    /// it; a sink that reports what it missed (a WS tee's `frames_dropped`) counts it here.
    fn frame_undecodable(&mut self) {}

    /// A telephone-event press (RFC 4733 §2.3) seen on the stream this sink taps: `digit` is the event
    /// rendered as a character (`0`-`9`, `*`, `#`, `A`-`D`) and `duration_ms` its length (RFC 4733
    /// §2.3.5, converted from the event's own clock). The default ignores it; a sink that forwards
    /// DTMF to a controller (the hosted WS bridge) overrides it.
    fn on_dtmf(&mut self, _digit: char, _duration_ms: u32) {}

    /// Flush/finalize the sink at end of stream (close a file, send a final WS frame, …).
    fn finish(&mut self) {}

    /// An optional caller-assigned label, so one sink can be detached without disturbing the others on
    /// the same tap. A SIPREC fork leaves it `None` (its lifetime is the subscription's); a WS tee
    /// carries its stream id, so detaching the tee never tears down a subscription forking the same leg.
    fn tag(&self) -> Option<&str> {
        None
    }
}

/// Distributes each PCM frame to every attached sink.
#[derive(Default)]
pub struct FanOut {
    sinks: Vec<Box<dyn MediaSink>>,
}

impl FanOut {
    /// An empty fan-out.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a sink.
    pub fn add(&mut self, sink: Box<dyn MediaSink>) {
        self.sinks.push(sink);
    }

    /// Number of attached sinks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sinks.len()
    }

    /// Whether no sinks are attached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    /// Write one PCM frame to every sink.
    pub fn write_pcm(&mut self, pcm: &[i16]) {
        for sink in &mut self.sinks {
            sink.write_pcm(pcm);
        }
    }

    /// Tell every sink a telephone-event press was seen on the stream (RFC 4733).
    pub fn on_dtmf(&mut self, digit: char, duration_ms: u32) {
        for sink in &mut self.sinks {
            sink.on_dtmf(digit, duration_ms);
        }
    }

    /// Finalize every sink.
    pub fn finish(&mut self) {
        for sink in &mut self.sinks {
            sink.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A sink that records what it received, for assertions.
    #[derive(Clone, Default)]
    struct CapturingSink {
        frames: Arc<Mutex<Vec<Vec<i16>>>>,
        finished: Arc<Mutex<bool>>,
    }

    impl MediaSink for CapturingSink {
        fn write_pcm(&mut self, pcm: &[i16]) {
            self.frames.lock().expect("lock").push(pcm.to_vec());
        }
        fn finish(&mut self) {
            *self.finished.lock().expect("lock") = true;
        }
    }

    /// A sink that overrides `on_dtmf`, next to one that keeps the default.
    #[derive(Clone, Default)]
    struct DtmfSink {
        presses: Arc<Mutex<Vec<(char, u32)>>>,
    }

    impl MediaSink for DtmfSink {
        fn write_pcm(&mut self, _pcm: &[i16]) {}
        fn on_dtmf(&mut self, digit: char, duration_ms: u32) {
            self.presses
                .lock()
                .expect("lock")
                .push((digit, duration_ms));
        }
    }

    #[test]
    fn dtmf_reaches_sinks_that_ask_for_it_and_is_ignored_by_the_rest() {
        let listening = DtmfSink::default();
        let plain = CapturingSink::default();
        let mut fanout = FanOut::new();
        fanout.add(Box::new(plain.clone()));
        fanout.add(Box::new(listening.clone()));
        fanout.on_dtmf('5', 120);
        fanout.on_dtmf('#', 80);
        assert_eq!(
            *listening.presses.lock().expect("lock"),
            vec![('5', 120), ('#', 80)]
        );
        assert!(
            plain.frames.lock().expect("lock").is_empty(),
            "no audio from a press"
        );
    }

    #[test]
    fn distributes_frames_to_every_sink() {
        let first = CapturingSink::default();
        let second = CapturingSink::default();
        let mut fanout = FanOut::new();
        fanout.add(Box::new(first.clone()));
        fanout.add(Box::new(second.clone()));
        assert_eq!(fanout.len(), 2);

        fanout.write_pcm(&[1, 2, 3]);
        fanout.write_pcm(&[4, 5, 6]);
        fanout.finish();

        for sink in [&first, &second] {
            let frames = sink.frames.lock().expect("lock");
            assert_eq!(*frames, vec![vec![1, 2, 3], vec![4, 5, 6]]);
            assert!(*sink.finished.lock().expect("lock"));
        }
    }

    #[test]
    fn empty_fanout_is_a_noop() {
        let mut fanout = FanOut::new();
        assert!(fanout.is_empty());
        fanout.write_pcm(&[1, 2, 3]); // must not panic with no sinks
        fanout.finish();
    }
}
