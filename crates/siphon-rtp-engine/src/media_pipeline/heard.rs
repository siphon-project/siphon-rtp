//! The **heard view** of a direction: which of the sinks that stand in for "what the party this
//! direction faces hears" replace the plaintext taps and forks of the same label.
//!
//! A bridged recording or a tee carries a "heard" channel: what one party hears. While a takeover
//! isolates the call, that is the bot, so the sink carrying it is an egress tap of the direction
//! that faces the party, and the plaintext tap or ingress fork of the same label (which would carry
//! the other party's voice, the channel's old meaning) is muted. The view is a property of the
//! direction rather than of the isolation, so a join that does not isolate anything can use it too.

use super::split::HeardSinks;
use super::Direction;

/// The labels of the sinks that stand in for a channel of this direction's heard side.
#[derive(Debug, Default)]
pub(super) struct HeardView {
    tags: Vec<String>,
}

impl HeardView {
    /// The muted labels.
    pub(super) fn tags(&self) -> &[String] {
        &self.tags
    }

    /// Whether `tag` stands in for a channel here.
    pub(super) fn mutes(&self, tag: &str) -> bool {
        self.tags.iter().any(|heard| heard == tag)
    }

    /// Replace the muted labels.
    pub(super) fn set(&mut self, tags: Vec<String>) {
        self.tags = tags;
    }

    /// Mute `tag`, once.
    fn add(&mut self, tag: String) {
        if !self.tags.contains(&tag) {
            self.tags.push(tag);
        }
    }

    /// Stop muting `tag`.
    fn forget(&mut self, tag: &str) {
        self.tags.retain(|heard| heard != tag);
    }

    /// Stop muting anything.
    pub(super) fn clear(&mut self) {
        self.tags.clear();
    }
}

impl Direction {
    /// The labels of the plaintext taps this direction does not offer its ingress to now: while the
    /// party this direction faces hears the bot, a bridged recording's "what that party hears" channel
    /// is the bot (an egress tap of this direction) and not the voice of the party it decodes.
    pub(super) fn heard_taps(&self) -> &[String] {
        self.heard.tags()
    }

    /// Feed the ingress forks the decoded audio, except those labelled as standing in for the
    /// party this direction faces being played the bot: a tee's callee channel is the bot while
    /// the taken party hears it, not the voice this direction decodes.
    pub(super) fn write_forks(&mut self, decoded: &[i16]) {
        let muted = &self.heard;
        for fork in &mut self.forks {
            if muted.tags().is_empty() || fork.tag().is_none_or(|tag| !muted.mutes(tag)) {
                fork.write_pcm(decoded);
            }
        }
    }

    /// Take the sinks that stand in for a channel off, and let the plaintext taps and forks of the
    /// same labels be offered the party's own audio again: the isolation or the join that made the
    /// view has ended, so a tap muted for it must not stay muted.
    pub(super) fn drop_heard_taps(&mut self) {
        self.egress_taps
            .retain(|tap| tap.tag().is_none_or(|tag| !self.heard.mutes(tag)));
        self.heard.clear();
    }

    /// A sink that stood for `tag` is gone: its plaintext tap or fork is offered the audio again.
    pub(super) fn forget_heard(&mut self, tag: &str) {
        self.heard.forget(tag);
    }

    /// Hand `heard` to this direction as egress taps standing in for plaintext taps of the same label
    /// ([`super::split::SplitAttach::heard`]). Whatever a label already stood for is replaced, so
    /// attaching twice never doubles a sink.
    pub(super) fn adopt_heard(&mut self, heard: HeardSinks) {
        for (tag, sink) in heard {
            self.egress_taps
                .retain(|tap| tap.tag() != Some(tag.as_str()));
            self.prepare_relay_tap();
            self.egress_taps.push(sink);
            // Muted only where something stands in for the party: a refused attach (a relay-only
            // direction is not isolated) leaves the plaintext tap offered the audio for good.
            if self.split.is_some() || self.has_join() {
                self.heard.add(tag);
            }
        }
    }
}
