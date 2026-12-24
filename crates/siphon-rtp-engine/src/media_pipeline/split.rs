//! The actor's half of the **split bridge**: isolating the two parties from each other and playing
//! each of them the audio a bot sends back for it.
//!
//! While a split is attached each direction of the call is *isolated*: it still decodes what its
//! party says, which feeds the uplink forks, the recordings, the interception taps and the DTMF
//! detector exactly as before, but nothing it decodes is re-encoded toward the other party. What the
//! party hears instead is rendered on the actor's 20 ms playout tick ([`Direction::tick_split`]): one
//! chunk from its playout queue ([`PlayoutReader`]), or silence when the queue is empty, encoded in
//! the codec the leg negotiated and sent on the egress stream the direction already runs, so the
//! sequence numbers, timestamps and SRTP index carry on without a seam. The tick is the clock, so the
//! two directions never wait on each other and a queue the bot leaves empty is silence, not a stall.
//!
//! A direction is isolated **before** it is fed: [`MediaRegistry::mark_split`] makes
//! [`MediaRegistry::register`] start every actor registered for the call isolated and silent, so an
//! actor built mid-split (a re-offer, a promotion) never lets one party's audio reach the other in the
//! moment before its playout queues are attached.

use siphon_rtp_dsp::resample::Resampler;
use siphon_rtp_dsp::NoiseSuppressor;
use siphon_rtp_media::bridge::split::{MonoPlayoutReader, PlayoutReader};
use siphon_rtp_media::bridge::wire_resampler;
use siphon_rtp_media::fanout::MediaSink;

/// The sinks that take what the taken party is played (a bridged recording's "heard" channel), by tag.
pub type HeardSinks = Vec<(String, Box<dyn MediaSink>)>;

use super::{
    Direction, MediaCall, MediaControl, MediaInput, MediaRegistry, Outbound, TakeoverView,
    MAX_FRAME_SAMPLES,
};

/// What plays to one party while the call is isolated.
pub enum PlayoutSource {
    /// A split's stereo queue: chunks at the wire rate, converted to the party's rate by the actor.
    Wire(PlayoutReader),
    /// A takeover's mono queue, already at the party's own rate (the bridge shell converted it), so
    /// the actor resamples nothing. `rate_hz` is the rate the shell built it for, checked against the
    /// rate the direction encodes at.
    Party {
        /// The bot's audio for this party, one chunk per tick.
        reader: MonoPlayoutReader,
        /// The party rate the queue was built at.
        rate_hz: u32,
    },
}

/// What the egress taps of an isolated direction are fed (see `Direction::feed_split_taps`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IsolationTaps {
    /// What the other party said, converted as the direct path would have: the recording of a split
    /// keeps the parties' own voices and never the bot's.
    #[default]
    OtherPartyVoice,
    /// What is played to the party, the bot's audio or the silence of a parked party: a takeover has
    /// no other party's voice for the party to have heard, so an egress tap means what the wire carries.
    WhatIsPlayed,
}

/// What a [`MediaControl::SplitAttach`](super::MediaControl::SplitAttach) hands the actor: what plays
/// to each party and how the isolation treats the egress taps. A split plays both parties; a takeover
/// plays the taken party only, and the other one is parked (digital silence on its own stream).
pub struct SplitAttach {
    /// What is played to the offerer (leg A).
    pub toward_a: Option<PlayoutSource>,
    /// What is played to the answerer (leg B).
    pub toward_b: Option<PlayoutSource>,
    /// The L16 rate of the queued chunks of a [`PlayoutSource::Wire`], in Hz.
    pub wire_rate_hz: u32,
    /// Whether to suppress noise on the offerer's uplink, and on the answerer's.
    pub noise_suppression: [bool; 2],
    /// The split's generation: shared with the engine, read before any control lifts the isolation.
    pub epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The generation `epoch` was at when this attach was built. An attach the engine gave up on
    /// (it bumped the generation) and the actor applies late is ignored, like a late detach.
    pub issued: u64,
    /// What the egress taps toward A and toward B are fed.
    pub taps: (IsolationTaps, IsolationTaps),
    /// Set by the actor when it could not play a source (the queue's rate is not the rate the leg
    /// encodes, or no conversion to it exists): the party then hears silence, and whoever attached
    /// reads this once the attach is confirmed, to refuse instead of reporting a bridge that plays
    /// nothing.
    pub rejected: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// A takeover's recordings and WebSocket tees whose "what the taken party hears" channel was
    /// riding the other party's voice (a recording started on a crypto bridge, a tee's callee
    /// channel): each is a label and a sink for that channel, fed what is played to the taken party from here on, while the plaintext
    /// tap or fork of that label stops offering the other party's voice to it. Both go back when the
    /// takeover ends ([`MediaCall::end_split`]).
    pub heard: HeardSinks,
}

impl SplitAttach {
    /// A split: each party plays its own channel of the bot's stereo stream.
    #[must_use]
    pub fn stereo(
        (toward_a, toward_b): (PlayoutReader, PlayoutReader),
        wire_rate_hz: u32,
        noise_suppression: [bool; 2],
        epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self {
            toward_a: Some(PlayoutSource::Wire(toward_a)),
            toward_b: Some(PlayoutSource::Wire(toward_b)),
            wire_rate_hz,
            noise_suppression,
            issued: epoch.load(std::sync::atomic::Ordering::Acquire),
            epoch,
            taps: (
                IsolationTaps::OtherPartyVoice,
                IsolationTaps::OtherPartyVoice,
            ),
            rejected: Default::default(),
            heard: Vec::new(),
        }
    }

    /// A takeover of one party: `toward_taken` (at `party_rate_hz`) plays to the party the bot took,
    /// and the other party is isolated and played digital silence.
    #[must_use]
    pub fn takeover(
        taken_is_offerer: bool,
        toward_taken: MonoPlayoutReader,
        party_rate_hz: u32,
        epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        let taken = Some(PlayoutSource::Party {
            reader: toward_taken,
            rate_hz: party_rate_hz,
        });
        let (toward_a, toward_b) = if taken_is_offerer {
            (taken, None)
        } else {
            (None, taken)
        };
        Self {
            toward_a,
            toward_b,
            wire_rate_hz: party_rate_hz,
            noise_suppression: [false, false],
            issued: epoch.load(std::sync::atomic::Ordering::Acquire),
            epoch,
            // What the taken party is played is what an egress tap toward it means. Toward the parked
            // party it is the voice it would have heard, the taken party's: a recording of the call
            // keeps its second channel on the answerer when the answerer is the one the bot took.
            taps: if taken_is_offerer {
                (IsolationTaps::WhatIsPlayed, IsolationTaps::WhatIsPlayed)
            } else {
                (IsolationTaps::OtherPartyVoice, IsolationTaps::WhatIsPlayed)
            },
            rejected: Default::default(),
            heard: Vec::new(),
        }
    }

    /// The takeover's recordings that tap the other party's plaintext for their "what the taken
    /// party hears" channel, which the bot replaces for as long as the takeover lasts.
    #[must_use]
    pub fn with_heard(mut self, heard: HeardSinks) -> Self {
        self.heard = heard;
        self
    }
}

/// One direction's split state. Present means the direction is isolated.
pub(super) struct SplitEgress {
    /// What plays to the party; `None` until [`SplitAttach`] arrives, or for a parked party, when it
    /// plays silence.
    reader: Option<PlayoutSource>,
    /// Wire rate to egress rate, for a [`PlayoutSource::Wire`]; `None` when they are equal.
    resampler: Option<Resampler>,
    /// Scratch the tick renders into: one chunk at the egress rate. Allocated once.
    pcm: Vec<i16>,
    /// A noise suppressor this attach added to the direction's ingress (so a detach removes it).
    added_noise_suppressor: bool,
    /// The generation this isolation belongs to (see [`MediaControl::SplitDetach`]).
    epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Scratch for converting what the direction decoded into the rate its egress taps expect.
    tap_pcm: Vec<i16>,
    /// What the direction's egress taps are fed.
    taps: IsolationTaps,
    /// The labels of the plaintext taps this direction does not offer its ingress to while the party
    /// it faces hears the bot: a takeover's recordings carry the bot on those channels instead, in
    /// sinks that are egress taps of this direction (see [`SplitAttach::heard`]).
    heard_tags: Vec<String>,
}

impl SplitEgress {
    /// The labels this isolation mutes (see [`SplitAttach::heard`]).
    pub(super) fn heard_tags(&self) -> &[String] {
        &self.heard_tags
    }

    fn isolated(epoch: std::sync::Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self {
            epoch,
            reader: None,
            resampler: None,
            pcm: Vec::with_capacity(MAX_FRAME_SAMPLES),
            added_noise_suppressor: false,
            tap_pcm: Vec::with_capacity(MAX_FRAME_SAMPLES),
            taps: IsolationTaps::OtherPartyVoice,
            heard_tags: Vec::new(),
        }
    }
}

/// How long a control that changes what a call's parties hear may take to reach and be applied by its
/// actor: past it the caller is told it is not known to have been, and keeps its own state.
pub const CONTROL_CONFIRM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// What a [`MediaControl::SplitDetach`] did, as the actor answers it in the same step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachOutcome {
    /// The isolation was lifted by this control.
    Lifted,
    /// The call was not isolated: an earlier detach had already been applied.
    AlreadyOpen,
    /// The control was issued under an earlier generation and was ignored; the isolation stands.
    Stale,
}

/// Why a control could not be confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfirmError {
    /// The call has no media actor.
    #[error("the call has no media actor")]
    NoActor,
    /// The actor's mailbox stayed full, or the actor did not apply the controls, within
    /// [`CONTROL_CONFIRM_TIMEOUT`].
    #[error("the media actor did not confirm within {} ms", CONTROL_CONFIRM_TIMEOUT.as_millis())]
    TimedOut,
    /// The actor stopped while the controls were on their way.
    #[error("the media actor stopped")]
    Gone,
}

impl MediaRegistry {
    /// Mark `call_id` as carrying a split bridge: every actor registered for it from now on starts
    /// isolated. Cleared by [`Self::unmark_split`].
    pub fn mark_split(&self, call_id: &str) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.split_calls
            .entry(call_id.to_string())
            .or_default()
            .clone()
    }

    /// The generation of the split marked on `call_id`, shared with the actors that carry it.
    #[must_use]
    pub fn split_epoch(
        &self,
        call_id: &str,
    ) -> Option<std::sync::Arc<std::sync::atomic::AtomicU64>> {
        self.split_calls.get(call_id).map(|epoch| epoch.clone())
    }

    /// Start a new generation of `call_id`'s split: a control issued under an earlier one that an
    /// actor applies late is ignored. Called whenever a control that lifts isolation could not be
    /// confirmed, so it cannot take effect after the caller has been told it failed.
    pub fn bump_split_epoch(&self, call_id: &str) {
        if let Some(epoch) = self.split_calls.get(call_id) {
            epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    /// Clear [`Self::mark_split`].
    pub fn unmark_split(&self, call_id: &str) {
        self.split_calls.remove(call_id);
        self.takeover_views.remove(call_id);
    }

    /// Record that `call_id`'s split is a takeover of the offerer (`taken_is_offerer`) or of the
    /// answerer, so an actor registered for the call (a re-offer's answer) starts with the takeover's
    /// view, and the labels added to it ([`Self::add_takeover_view_tag`]) never carry the other
    /// party's voice to a channel that is the bot. Keeps the labels it already has.
    pub fn ensure_takeover_view(&self, call_id: &str, taken_is_offerer: bool) {
        // Only for a call still marked, and the mark is held across the insert so a concurrent unmark
        // cannot leave a view that nothing would clear.
        if let Some(_mark) = self.split_calls.get(call_id) {
            self.takeover_views
                .entry(call_id.to_string())
                .or_insert_with(|| TakeoverView {
                    taken_is_offerer,
                    heard: Vec::new(),
                });
        }
    }

    /// Add a label to the takeover's view ([`Self::ensure_takeover_view`]); `false` when the call has no
    /// takeover view.
    pub fn add_takeover_view_tag(&self, call_id: &str, tag: &str) -> bool {
        match self.takeover_views.get_mut(call_id) {
            Some(mut view) => {
                if !view.heard.iter().any(|known| known == tag) {
                    view.heard.push(tag.to_string());
                }
                true
            }
            None => false,
        }
    }

    /// Take a label off the takeover's view (the tap it named ended).
    pub fn drop_takeover_view_tag(&self, call_id: &str, tag: &str) {
        if let Some(mut view) = self.takeover_views.get_mut(call_id) {
            view.heard.retain(|known| known != tag);
        }
    }

    /// Whether the takeover's view of `call_id` names `tag`.
    #[must_use]
    pub fn takeover_view_has_tag(&self, call_id: &str, tag: &str) -> bool {
        self.takeover_views
            .get(call_id)
            .is_some_and(|view| view.heard.iter().any(|known| known == tag))
    }

    /// Whether `call_id`'s split is a takeover.
    #[must_use]
    pub fn has_takeover_view(&self, call_id: &str) -> bool {
        self.takeover_views.contains_key(call_id)
    }

    /// Whether the takeover on `call_id` took the offerer (`Some(true)`) or the answerer
    /// (`Some(false)`); `None` when the call is not taken over.
    #[must_use]
    pub fn takeover_is_of_offerer(&self, call_id: &str) -> Option<bool> {
        self.takeover_views
            .get(call_id)
            .map(|view| view.taken_is_offerer)
    }

    /// How many calls are marked as carrying a split bridge (zero once every split is gone).
    #[must_use]
    pub fn split_marked_count(&self) -> usize {
        self.split_calls.len()
    }

    /// Whether `call_id` is marked as carrying a split bridge.
    #[must_use]
    pub fn is_split_marked(&self, call_id: &str) -> bool {
        self.split_calls.contains_key(call_id)
    }

    /// Ask a call's actor to take a split off ([`MediaControl::SplitDetach`]) under the generation it is
    /// at now, and return what it did. The check and the un-isolation are one step in the actor and it
    /// answers on the control itself, so there is no gap between "applied" and "confirmed" for a
    /// barrier to lose: a timeout means the answer was not heard, not that nothing happened, and a
    /// retry asks again ([`DetachOutcome::AlreadyOpen`] says it had).
    pub async fn split_detach(
        &self,
        call_id: &str,
        tag: &str,
        stop_plays: bool,
    ) -> Result<DetachOutcome, ConfirmError> {
        let mailbox = self
            .calls
            .get(call_id)
            .map(|handle| handle.mailbox.clone())
            .ok_or(ConfirmError::NoActor)?;
        let epoch = self
            .split_epoch(call_id)
            .map_or(0, |epoch| epoch.load(std::sync::atomic::Ordering::Acquire));
        let (reply, answered) = tokio::sync::oneshot::channel();
        let control = MediaControl::SplitDetach {
            epoch,
            tag: tag.to_string(),
            stop_plays,
            reply: Some(reply),
        };
        let delivery = async {
            mailbox
                .send_async(MediaInput::Control(control))
                .await
                .map_err(|_| ConfirmError::Gone)?;
            answered.await.map_err(|_| ConfirmError::Gone)
        };
        tokio::time::timeout(CONTROL_CONFIRM_TIMEOUT, delivery)
            .await
            .map_err(|_| ConfirmError::TimedOut)?
    }

    /// Send `controls` to a call's actor and return once it has **applied** them, in order.
    ///
    /// [`MediaRegistry::control`] is `try_send` into a mailbox the call's packets share, so under
    /// packet pressure it can lose a control, and for one that changes who hears whom that is not an
    /// option. This waits for room (bounded), then for a [`MediaControl::Barrier`] queued behind them,
    /// which the actor answers only after everything before it. On `Err` the controls may have been
    /// applied in part; the caller treats the state as unknown and tries again.
    pub async fn control_confirmed(
        &self,
        call_id: &str,
        controls: Vec<MediaControl>,
    ) -> Result<(), ConfirmError> {
        // The guard is dropped before anything is awaited.
        let mailbox = self
            .calls
            .get(call_id)
            .map(|handle| handle.mailbox.clone())
            .ok_or(ConfirmError::NoActor)?;
        let (reply, applied) = tokio::sync::oneshot::channel();
        let delivery = async {
            for control in controls {
                mailbox
                    .send_async(MediaInput::Control(control))
                    .await
                    .map_err(|_| ConfirmError::Gone)?;
            }
            mailbox
                .send_async(MediaInput::Control(MediaControl::Barrier { reply }))
                .await
                .map_err(|_| ConfirmError::Gone)?;
            applied.await.map_err(|_| ConfirmError::Gone)
        };
        tokio::time::timeout(CONTROL_CONFIRM_TIMEOUT, delivery)
            .await
            .map_err(|_| ConfirmError::TimedOut)?
    }
}

#[cfg(test)]
impl MediaRegistry {
    /// Test double of an actor that has stopped reading: swap `call_id`'s mailbox for one with room for
    /// a single more control and nobody draining it. Returns the real mailbox, for [`Self::unwedge_mailbox`], and the receiver that
    /// keeps the stand-in open.
    pub(crate) fn wedge_mailbox(
        &self,
        call_id: &str,
    ) -> Option<(flume::Sender<MediaInput>, flume::Receiver<MediaInput>)> {
        let mut handle = self.calls.get_mut(call_id)?;
        let (stalled, unread) = flume::bounded(2);
        stalled
            .try_send(MediaInput::Control(MediaControl::Silence(false)))
            .ok()?;
        Some((std::mem::replace(&mut handle.mailbox, stalled), unread))
    }

    /// [`Self::wedge_mailbox`] with room for everything a teardown may send: nothing is read, and
    /// nothing is refused, so a test can see which controls were sent.
    pub(crate) fn wedge_mailbox_unbounded(
        &self,
        call_id: &str,
    ) -> Option<(flume::Sender<MediaInput>, flume::Receiver<MediaInput>)> {
        let mut handle = self.calls.get_mut(call_id)?;
        let (stalled, unread) = flume::unbounded();
        Some((std::mem::replace(&mut handle.mailbox, stalled), unread))
    }

    /// Put back the mailbox [`Self::wedge_mailbox`] took out.
    pub(crate) fn unwedge_mailbox(&self, call_id: &str, mailbox: flume::Sender<MediaInput>) {
        if let Some(mut handle) = self.calls.get_mut(call_id) {
            handle.mailbox = mailbox;
        }
    }
}

impl Direction {
    /// Isolate this direction: nothing it decodes is sent toward the other party from here on, and the
    /// party it faces hears silence until a playout queue is attached. A relay-only direction forwards
    /// verbatim and cannot be isolated; the engine promotes a split call to a processing actor first.
    fn isolate(&mut self, epoch: std::sync::Arc<std::sync::atomic::AtomicU64>) {
        if self.relay_only {
            tracing::error!(
                target: "siphon_rtp::media",
                "a relay-only direction cannot be isolated for a split; its audio still crosses"
            );
            return;
        }
        if self.split.is_none() {
            self.split = Some(Box::new(SplitEgress::isolated(epoch)));
        }
        // Whatever of the other party's audio is still waiting to be framed must not go out.
        self.repacketizer.clear();
        self.pending_marker = false;
    }

    /// Play `source` to the party this direction's egress faces (`None` parks it: silence), isolating
    /// the direction and setting what its egress taps are fed.
    fn attach_playout(
        &mut self,
        source: Option<PlayoutSource>,
        wire_rate_hz: u32,
        epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
        taps: IsolationTaps,
    ) -> bool {
        self.isolate(epoch);
        let egress_rate = self.egress_sample_rate;
        let resampler = match &source {
            Some(PlayoutSource::Wire(_)) => match wire_resampler(wire_rate_hz, egress_rate) {
                Ok(resampler) => resampler,
                Err(error) => {
                    tracing::error!(
                        target: "siphon_rtp::media",
                        %error,
                        wire_rate_hz,
                        egress_rate,
                        "split playout cannot be converted to the leg's rate; the party hears silence"
                    );
                    return false;
                }
            },
            // The bridge shell converted it already: the actor never resamples a takeover's audio.
            Some(PlayoutSource::Party { rate_hz, .. }) if *rate_hz != egress_rate => {
                tracing::error!(
                    target: "siphon_rtp::media",
                    party_rate_hz = *rate_hz,
                    egress_rate,
                    "takeover playout is not at the rate the leg encodes; the party hears silence"
                );
                return false;
            }
            Some(PlayoutSource::Party { .. }) | None => None,
        };
        if let Some(split) = self.split.as_mut() {
            split.reader = source;
            split.resampler = resampler;
            split.taps = taps;
        }
        true
    }

    /// Suppress noise on this direction's decoded ingress, which is the uplink the bot receives.
    fn enable_uplink_noise_suppression(&mut self) {
        if self.noise_suppressor.is_some() {
            return;
        }
        match NoiseSuppressor::new(self.decoder.params().sample_rate_hz) {
            Ok(suppressor) => {
                self.noise_suppressor = Some(suppressor);
                if let Some(split) = self.split.as_mut() {
                    split.added_noise_suppressor = true;
                }
            }
            Err(error) => tracing::warn!(
                target: "siphon_rtp::media",
                %error,
                "uplink noise suppression is not available at this leg's rate"
            ),
        }
    }

    /// Whether this direction's ingress is dropped undecoded because a prompt or burst plays toward
    /// its party. An isolated direction (a split or a takeover) transcodes nothing toward its party
    /// anyway, but its decode still has to run: it feeds the bot, the forks and the recordings with
    /// what the other party says, and a prompt played to the parked party must not cut that off.
    pub(super) fn ingress_yields_to_injection(&self) -> bool {
        self.injection.is_some() && self.split.is_none()
    }

    /// Whether this direction is isolated under generation `issued`.
    fn split_is_current(&self, issued: u64) -> bool {
        self.split
            .as_ref()
            .is_some_and(|split| split.epoch.load(std::sync::atomic::Ordering::Acquire) == issued)
    }

    /// End the isolation: this direction carries its party's audio to the other again, and the
    /// recording channels a takeover moved onto what is played go back to the other party's voice.
    fn end_split(&mut self) {
        if let Some(split) = self.split.take() {
            if split.added_noise_suppressor {
                self.noise_suppressor = None;
            }
            self.egress_taps.retain(|tap| {
                tap.tag()
                    .is_none_or(|tag| !split.heard_tags.iter().any(|heard| heard == tag))
            });
            self.repacketizer.clear();
        }
    }

    /// The labels of the plaintext taps this direction does not offer its ingress to now: while the
    /// party this direction faces hears the bot, a bridged recording's "what that party hears" channel
    /// is the bot (an egress tap of this direction) and not the voice of the party it decodes.
    pub(super) fn heard_taps(&self) -> &[String] {
        match &self.split {
            Some(split) => &split.heard_tags,
            None => &[],
        }
    }

    /// Feed the ingress forks the decoded audio, except those labelled as standing in for the
    /// party this direction faces being played the bot: a tee's callee channel is the bot while
    /// the taken party hears it, not the voice this direction decodes.
    pub(super) fn write_forks(&mut self, decoded: &[i16]) {
        let muted: &[String] = match &self.split {
            Some(split) => &split.heard_tags,
            None => &[],
        };
        for fork in &mut self.forks {
            if muted.is_empty()
                || fork
                    .tag()
                    .is_none_or(|tag| !muted.iter().any(|heard| heard == tag))
            {
                fork.write_pcm(decoded);
            }
        }
    }

    /// A sink that stood for `tag` is gone: its plaintext tap or fork is offered the audio again.
    pub(super) fn forget_heard(&mut self, tag: &str) {
        if let Some(split) = self.split.as_mut() {
            split.heard_tags.retain(|heard| heard != tag);
        }
    }

    /// Whether this direction is isolated under generation `issued`, which is when a sink may stand
    /// in for a channel that carried the other party.
    fn takes_heard(&self, issued: u64) -> bool {
        // Isolated is enough: a sink that arrives before the takeover's own attach (a tee that
        // registered meanwhile) is muted by label and unfed until the bot is played, so it never
        // carries the parked party's voice meanwhile.
        self.split_is_current(issued)
    }

    /// Hand `heard` to this direction as egress taps standing in for plaintext taps of the same label
    /// ([`SplitAttach::heard`]). Whatever a label already stood for is replaced, so attaching twice
    /// never doubles a sink.
    fn adopt_heard(&mut self, heard: HeardSinks) {
        for (tag, sink) in heard {
            self.egress_taps
                .retain(|tap| tap.tag() != Some(tag.as_str()));
            self.prepare_relay_tap();
            self.egress_taps.push(sink);
            if let Some(split) = self.split.as_mut() {
                if !split.heard_tags.contains(&tag) {
                    split.heard_tags.push(tag);
                }
            }
        }
    }

    /// Keep an egress tap meaning what it meant before the split. A tap on a party's egress records
    /// what the other party said as the party would have heard it (a `both` recording of a two-party
    /// call takes its second channel there), so while the split plays the party the bot instead, the
    /// tap is fed what this direction decoded, converted to the egress rate as the direct path would
    /// have done. A recording thereby keeps the parties' own voices, never the bot's.
    pub(super) fn feed_split_taps(&mut self, decoded: &[i16]) {
        // A prompt playing toward this party feeds the tap itself (`emit_encoded`); feeding the other
        // party's voice as well would put two frames per tick into the ring, which drops the oldest.
        // A DTMF burst writes no PCM to the tap, so it does not cut the voice from it.
        if self.egress_taps.is_empty() || matches!(self.injection, Some(super::Injection::Audio(_)))
        {
            return;
        }
        let Some(mut split) = self.split.take() else {
            return;
        };
        if split.taps == IsolationTaps::WhatIsPlayed {
            // The tap is fed what is played, on the playout tick.
            self.split = Some(split);
            return;
        }
        let mut converted = std::mem::take(&mut split.tap_pcm);
        converted.clear();
        let frame: &[i16] = match self.resampler.as_mut() {
            Some(resampler) => {
                resampler.process(decoded, &mut converted);
                &converted
            }
            None => decoded,
        };
        for tap in &mut self.egress_taps {
            // A tap standing in for the bot is fed what is played, never the voice of the party it
            // faces: a sink adopted before the takeover's own attach plays nothing until then.
            if tap
                .tag()
                .is_some_and(|tag| split.heard_tags.iter().any(|heard| heard == tag))
            {
                continue;
            }
            tap.write_pcm(frame);
        }
        split.tap_pcm = converted;
        self.split = Some(split);
    }

    /// One playout tick of an isolated direction: a chunk of the party's playout queue, or silence,
    /// rendered at the egress rate and sent as however many egress frames it makes. A blocked
    /// direction sends nothing; a silenced one (`silence_media`) sends silence whatever is queued.
    pub(super) fn tick_split(&mut self, out: &mut Vec<Outbound>) {
        if self.blocked {
            return;
        }
        let Some(mut split) = self.split.take() else {
            return;
        };
        let mut pcm = std::mem::take(&mut split.pcm);
        pcm.clear();
        match split.reader.as_ref() {
            Some(PlayoutSource::Wire(reader)) => {
                if let Some(chunk) = reader.pop() {
                    if !self.silenced {
                        match split.resampler.as_mut() {
                            Some(resampler) => resampler.process(&chunk, &mut pcm),
                            None => pcm.extend_from_slice(&chunk),
                        }
                    }
                    reader.recycle(chunk);
                }
            }
            Some(PlayoutSource::Party { reader, .. }) => {
                let chunk = (self.egress_sample_rate as usize / 1000 * 20).min(MAX_FRAME_SAMPLES);
                pcm.resize(chunk, 0);
                // An empty queue is silence (counted by the queue); `silence_media` plays silence
                // whatever is queued, and the queue is drained either way so it never backs up.
                let played = reader.pop_into(&mut pcm);
                if self.silenced || !played {
                    pcm.fill(0);
                }
            }
            None => {}
        }
        if pcm.is_empty() {
            // Nothing queued for this party: a 20 ms frame of digital silence keeps its stream going.
            let silence = self.egress_sample_rate as usize / 1000 * 20;
            pcm.resize(silence.min(MAX_FRAME_SAMPLES), 0);
        }
        // The isolation is back in place before the frame is sent, so the egress it is sent on knows
        // the call is split: that is what delivers the frame to an interception as what the party
        // hears (media_pipeline/x3_split.rs).
        self.split = Some(split);
        // What the bot sends is not what an egress tap records for a split (see `feed_split_taps`);
        // for a takeover it is exactly what the tap means.
        let taps = if self
            .split
            .as_ref()
            .is_some_and(|split| split.taps == IsolationTaps::OtherPartyVoice)
        {
            std::mem::take(&mut self.egress_taps)
        } else {
            Vec::new()
        };
        self.repacketize(&pcm, false, out);
        if !taps.is_empty() {
            self.egress_taps = taps;
        }
        if let Some(split) = self.split.as_mut() {
            split.pcm = pcm;
        }
    }
}

impl MediaCall {
    /// Attach a split's or a takeover's playout ([`MediaControl::SplitAttach`](super::MediaControl)):
    /// isolate both directions and play each party its source, or silence where it has none. `toward_a` is the direction whose egress
    /// faces A (`b_to_a`); an uplink option applies to the direction that decodes the party.
    pub fn attach_split(&mut self, attach: SplitAttach) {
        let SplitAttach {
            toward_a,
            toward_b,
            wire_rate_hz,
            noise_suppression,
            epoch,
            taps,
            rejected,
            heard,
            issued,
        } = attach;
        // An attach the engine gave up on (it started a new generation) must not isolate a call its
        // controller was told is not.
        if epoch.load(std::sync::atomic::Ordering::Acquire) != issued {
            return;
        }
        // The party the bot took is the one whose queue is the bot's: it is the one that hears it.
        let bot_toward_a = matches!(toward_a, Some(PlayoutSource::Party { .. }));
        let bot_toward_b = matches!(toward_b, Some(PlayoutSource::Party { .. }));
        let toward_a_played =
            self.b_to_a
                .attach_playout(toward_a, wire_rate_hz, epoch.clone(), taps.0);
        let toward_b_played = self
            .a_to_b
            .attach_playout(toward_b, wire_rate_hz, epoch, taps.1);
        if !(toward_a_played && toward_b_played) {
            rejected.store(true, std::sync::atomic::Ordering::Release);
        }
        if bot_toward_a {
            self.b_to_a.adopt_heard(heard);
        } else if bot_toward_b {
            self.a_to_b.adopt_heard(heard);
        }
        if noise_suppression[0] {
            self.a_to_b.enable_uplink_noise_suppression();
        }
        if noise_suppression[1] {
            self.b_to_a.enable_uplink_noise_suppression();
        }
    }

    /// Add sinks for channels that carry the other party to a takeover that is on already (a tee
    /// attached while the party is taken), if it is still the generation `issued`; otherwise the
    /// sinks are dropped and the channels keep what they carry.
    pub fn add_heard(&mut self, issued: u64, toward_a: bool, heard: HeardSinks) -> bool {
        // The direction whose egress faces the taken party: A's is `b_to_a`, B's is `a_to_b`.
        let facing_taken = if toward_a {
            &mut self.b_to_a
        } else {
            &mut self.a_to_b
        };
        if facing_taken.takes_heard(issued) {
            facing_taken.adopt_heard(heard);
            return true;
        }
        false
    }

    /// Start a call isolated and silent, with a takeover's view: the egress taps are fed what is
    /// played (silence, until the takeover's playout is attached) and the plaintext taps and forks
    /// labelled `heard` do not offer the other party's voice, so a replacement actor never carries
    /// it to a channel that is the bot. The labels go on the direction whose egress faces the taken
    /// party: the offerer's is `b_to_a`, the answerer's `a_to_b`.
    pub fn begin_takeover(
        &mut self,
        epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
        taken_is_offerer: bool,
        heard: Vec<String>,
    ) {
        self.begin_split(epoch);
        // The parked party's egress taps keep meaning what the taken party says (see
        // `SplitAttach::takeover`); every other tap means what is played.
        for (direction, parked) in [
            (&mut self.a_to_b, taken_is_offerer),
            (&mut self.b_to_a, !taken_is_offerer),
        ] {
            if let Some(split) = direction.split.as_mut() {
                split.taps = if parked && !taken_is_offerer {
                    IsolationTaps::OtherPartyVoice
                } else {
                    IsolationTaps::WhatIsPlayed
                };
            }
        }
        let facing_taken = if taken_is_offerer {
            &mut self.b_to_a
        } else {
            &mut self.a_to_b
        };
        if let Some(split) = facing_taken.split.as_mut() {
            split.heard_tags = heard;
        }
    }

    /// Start a call isolated and silent: what [`MediaRegistry::register`](super::MediaRegistry) does
    /// to an actor registered for a call with a split on it.
    pub fn begin_split(&mut self, epoch: std::sync::Arc<std::sync::atomic::AtomicU64>) {
        self.a_to_b.isolate(epoch.clone());
        self.b_to_a.isolate(epoch);
    }

    /// End the split ([`MediaControl::SplitDetach`](super::MediaControl)): take the split's forks
    /// (`tag`) off and let both directions carry their party's audio to the other again, on the
    /// egress streams they were already sending, **only** if the isolation is still the generation
    /// `issued` names. A detach the engine gave up on bumped the generation before it reported
    /// failure, so applying it late would reconnect two parties its controller was told were still
    /// isolated; it is ignored. A call that is not isolated at all has nothing to lift.
    pub fn end_split(&mut self, issued: u64, tag: &str) -> DetachOutcome {
        if !self.is_split() {
            // Already open (a detach that was applied and then not heard, or never needed): the forks
            // still come off, and the engine finishes its side.
            self.remove_forks_tagged(true, tag);
            self.remove_forks_tagged(false, tag);
            return DetachOutcome::AlreadyOpen;
        }
        if !(self.a_to_b.split_is_current(issued) || self.b_to_a.split_is_current(issued)) {
            tracing::warn!(
                target: "siphon_rtp::media",
                call_id = %self.call_id,
                issued,
                "a stale split detach was ignored: the split has moved on since it was issued"
            );
            return DetachOutcome::Stale;
        }
        self.remove_forks_tagged(true, tag);
        self.remove_forks_tagged(false, tag);
        self.a_to_b.end_split();
        self.b_to_a.end_split();
        DetachOutcome::Lifted
    }

    /// [`Self::end_split`], first ending every prompt, tone, DTMF burst and overlay that is playing
    /// when the isolation is a takeover's, the generation `issued` names: a `PlayFinished{Stopped}`
    /// is pushed on `events` for each prompt. What plays to the parked party of a takeover is the
    /// controller's, not the call's, and must not carry over into the two parties' own conversation
    /// (RFC 3550 §5.1: their streams go on, with their own audio). A detach that is stale, or of a
    /// call that is not isolated, or of a split rather than a takeover, stops nothing.
    pub fn end_split_ending_plays(
        &mut self,
        issued: u64,
        tag: &str,
        stop_plays: bool,
        events: &mut Vec<siphon_rtp_proto::Event>,
    ) -> DetachOutcome {
        // The flag is explicit (a takeover's own detach sets it), and the plays end only when the
        // isolation this detach names is still in force.
        let in_force = [&self.a_to_b, &self.b_to_a]
            .into_iter()
            .any(|direction| direction.split_is_current(issued));
        if stop_plays && in_force {
            self.stop_play(events);
        }
        self.end_split(issued, tag)
    }

    /// Whether either direction is isolated for a split.
    #[must_use]
    pub fn is_split(&self) -> bool {
        self.a_to_b.split.is_some() || self.b_to_a.split.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::ulaw_alaw_call;
    use super::super::CallHandle;
    use super::*;
    use siphon_rtp_media::bridge::split::playout;

    fn epoch() -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        std::sync::Arc::default()
    }

    fn interleaved(left: i16, right: i16, frames: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for _ in 0..frames {
            bytes.extend_from_slice(&left.to_le_bytes());
            bytes.extend_from_slice(&right.to_le_bytes());
        }
        bytes
    }

    fn attach(call: &mut MediaCall, rate: u32) -> siphon_rtp_media::bridge::PlayoutWriter {
        let (writer, [first, second]) = playout(rate);
        call.attach_split(SplitAttach::stereo(
            (first, second),
            rate,
            [false, false],
            epoch(),
        ));
        writer
    }

    #[test]
    fn a_call_begun_isolated_plays_silence_to_both_parties() {
        let mut call = ulaw_alaw_call();
        call.begin_split(epoch());
        assert!(call.is_split());
        let mut out = Vec::new();
        call.a_to_b.tick_split(&mut out);
        call.b_to_a.tick_split(&mut out);
        assert_eq!(out.len(), 2, "one egress frame per direction, per tick");
    }

    #[test]
    fn each_party_is_played_its_own_channel() {
        let mut call = ulaw_alaw_call();
        let mut writer = attach(&mut call, 8_000);
        writer.push_wire(&interleaved(8_000, -8_000, 160));
        let (mut toward_b, mut toward_a) = (Vec::new(), Vec::new());
        call.a_to_b.tick_split(&mut toward_b);
        call.b_to_a.tick_split(&mut toward_a);
        assert_eq!(toward_b.len(), 1);
        assert_eq!(toward_a.len(), 1);
        // µ-law: positive samples have the top bit set, negative ones do not.
        let b_payload = toward_b[0].data[12];
        let a_payload = toward_a[0].data[12];
        assert_ne!(
            b_payload & 0x80,
            a_payload & 0x80,
            "opposite signs on the two channels"
        );
        assert_ne!(toward_b[0].endpoint, toward_a[0].endpoint);
    }

    #[test]
    fn an_empty_queue_is_silence_and_the_stream_keeps_numbering() {
        let mut call = ulaw_alaw_call();
        let mut writer = attach(&mut call, 8_000);
        writer.push_wire(&interleaved(9_000, 9_000, 160));
        let mut out = Vec::new();
        for _ in 0..3 {
            call.a_to_b.tick_split(&mut out);
        }
        assert_eq!(out.len(), 3, "the tick is the clock: a frame every tick");
        let sequences: Vec<u16> = out
            .iter()
            .map(|packet| u16::from_be_bytes([packet.data[2], packet.data[3]]))
            .collect();
        assert_eq!(sequences[1], sequences[0].wrapping_add(1));
        assert_eq!(sequences[2], sequences[1].wrapping_add(1));
        assert!(
            out[1].data[12..]
                .iter()
                .all(|byte| *byte == out[2].data[12]),
            "the frames after the queued one are flat silence"
        );
    }

    #[test]
    fn a_blocked_direction_sends_nothing() {
        let mut call = ulaw_alaw_call();
        call.begin_split(epoch());
        call.set_blocked(true);
        let mut out = Vec::new();
        call.a_to_b.tick_split(&mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn a_wider_wire_rate_is_converted_to_the_leg_rate() {
        let mut call = ulaw_alaw_call();
        let mut writer = attach(&mut call, 16_000);
        writer.push_wire(&interleaved(5_000, 5_000, 320));
        let mut out = Vec::new();
        call.a_to_b.tick_split(&mut out);
        call.a_to_b.tick_split(&mut out);
        assert!(!out.is_empty());
        assert_eq!(out[0].data.len(), 12 + 160, "20 ms of 8 kHz G.711");
    }

    #[test]
    fn ending_the_split_ends_the_isolation() {
        let mut call = ulaw_alaw_call();
        let _writer = attach(&mut call, 8_000);
        assert!(call.is_split());
        call.end_split(0, "split");
        assert!(!call.is_split());
        let mut out = Vec::new();
        call.a_to_b.tick_split(&mut out);
        assert!(
            out.is_empty(),
            "a direction that is not split plays nothing"
        );
    }

    /// A detach issued under an earlier generation, applied late, does not reconnect the parties.
    #[test]
    fn a_stale_detach_is_ignored_and_the_current_one_lifts_the_isolation() {
        let mut call = ulaw_alaw_call();
        let generation = epoch();
        call.begin_split(generation.clone());
        let issued = generation.load(std::sync::atomic::Ordering::Acquire);
        // The sender gave up on it and moved the generation on.
        generation.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        assert_eq!(call.end_split(issued, "split"), DetachOutcome::Stale);
        assert!(call.is_split(), "the stale detach changed nothing");
        let current = generation.load(std::sync::atomic::Ordering::Acquire);
        call.end_split(current, "split");
        assert!(
            !call.is_split(),
            "the retry under the new generation lifts it"
        );
    }

    #[test]
    fn uplink_noise_suppression_is_added_for_the_split_and_removed_with_it() {
        let mut call = ulaw_alaw_call();
        let (_writer, [first, second]) = playout(8_000);
        call.attach_split(SplitAttach::stereo(
            (first, second),
            8_000,
            [true, false],
            epoch(),
        ));
        assert!(call.a_to_b.noise_suppressor.is_some());
        assert!(call.b_to_a.noise_suppressor.is_none());
        call.end_split(0, "split");
        assert!(call.a_to_b.noise_suppressor.is_none());
    }

    /// A mono queue at `rate`, with `samples` of `level` already queued, and the takeover attached to
    /// `call` for the offerer.
    fn take_over(
        call: &mut MediaCall,
        rate: u32,
        reader_rate: u32,
        level: i16,
    ) -> siphon_rtp_media::bridge::split::MonoPlayoutWriter {
        let (mut writer, reader) = siphon_rtp_media::bridge::split::playout_mono(reader_rate, 5);
        writer.push_pcm(&vec![level; reader_rate as usize / 1000 * 20 * 3]);
        call.attach_split(SplitAttach::takeover(true, reader, rate, epoch()));
        writer
    }

    fn sequence_of(packet: &Outbound) -> u16 {
        u16::from_be_bytes([packet.data[2], packet.data[3]])
    }

    #[test]
    fn a_takeover_plays_the_bot_to_the_taken_party_and_parks_the_other_on_its_own_stream() {
        let mut call = ulaw_alaw_call();
        let _writer = take_over(&mut call, 8_000, 8_000, 9_000);
        assert!(call.is_split());
        let (mut toward_a, mut toward_b) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            call.b_to_a.tick_split(&mut toward_a);
            call.a_to_b.tick_split(&mut toward_b);
        }
        assert_eq!(
            (toward_a.len(), toward_b.len()),
            (3, 3),
            "a frame per tick each"
        );
        // µ-law: a positive sample has the top bit set. The bot's audio is positive.
        assert!(
            toward_a.iter().all(|packet| packet.data[12] & 0x80 != 0),
            "the taken party hears the bot"
        );
        // The parked party hears digital silence, on the SSRC and the numbering it already had.
        assert!(
            toward_b.iter().all(|packet| packet.data[12..]
                .iter()
                .all(|byte| *byte == toward_b[0].data[12])),
            "flat A-law silence"
        );
        assert!(toward_b
            .iter()
            .all(|packet| packet.data[8..12] == 0xB000_0001u32.to_be_bytes()));
        assert_eq!(
            sequence_of(&toward_b[1]),
            sequence_of(&toward_b[0]).wrapping_add(1)
        );
        assert_eq!(
            sequence_of(&toward_b[2]),
            sequence_of(&toward_b[1]).wrapping_add(1)
        );
        assert_ne!(toward_a[0].endpoint, toward_b[0].endpoint);
    }

    #[test]
    fn a_takeover_queue_that_runs_dry_is_silence_and_the_stream_keeps_numbering() {
        let mut call = ulaw_alaw_call();
        let _writer = take_over(&mut call, 8_000, 8_000, 9_000);
        let mut out = Vec::new();
        for _ in 0..5 {
            call.b_to_a.tick_split(&mut out);
        }
        assert_eq!(out.len(), 5, "the tick is the clock");
        assert!(out[0].data[12] & 0x80 != 0, "queued audio first");
        assert!(
            out[4].data[12..]
                .iter()
                .all(|byte| *byte == out[4].data[12]),
            "then flat silence"
        );
        assert_eq!(sequence_of(&out[4]), sequence_of(&out[3]).wrapping_add(1));
    }

    #[test]
    fn a_takeover_queue_at_another_rate_than_the_leg_is_never_played() {
        let mut call = ulaw_alaw_call();
        // The shell built the queue for 16 kHz; the leg encodes 8 kHz: the actor does not resample it.
        let _writer = take_over(&mut call, 16_000, 16_000, 9_000);
        let mut out = Vec::new();
        call.b_to_a.tick_split(&mut out);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].data[12..]
                .iter()
                .all(|byte| *byte == out[0].data[12]),
            "silence, with the isolation kept"
        );
        assert!(call.is_split());
    }

    #[test]
    fn silence_media_silences_a_takeover_party_whatever_is_queued() {
        let mut call = ulaw_alaw_call();
        let _writer = take_over(&mut call, 8_000, 8_000, 9_000);
        call.b_to_a.silenced = true;
        let mut out = Vec::new();
        call.b_to_a.tick_split(&mut out);
        assert!(out[0].data[12..]
            .iter()
            .all(|byte| *byte == out[0].data[12]));
        assert_eq!(
            siphon_rtp_media::bridge::split::playout_chunk_samples(8_000),
            160
        );
    }

    #[derive(Clone, Default)]
    struct Tap(std::sync::Arc<std::sync::Mutex<Vec<i16>>>);

    impl siphon_rtp_media::fanout::MediaSink for Tap {
        fn write_pcm(&mut self, pcm: &[i16]) {
            if let Ok(mut heard) = self.0.lock() {
                heard.extend_from_slice(pcm);
            }
        }
    }

    #[test]
    fn a_takeover_egress_tap_records_what_is_played_and_a_split_one_the_parties_voice() {
        // Takeover: the tap on the taken party's egress carries the bot's audio.
        let mut call = ulaw_alaw_call();
        let tap = Tap::default();
        call.add_egress_fork(true, Box::new(tap.clone()));
        let _writer = take_over(&mut call, 8_000, 8_000, 9_000);
        let mut out = Vec::new();
        call.b_to_a.tick_split(&mut out);
        let heard = tap.0.lock().expect("tap").clone();
        assert_eq!(heard.len(), 160, "one played frame");
        assert!(
            heard.iter().all(|sample| *sample > 8_000),
            "the bot's level: {heard:?}"
        );

        // Split: the tick feeds the tap nothing (the party's own voice goes in on ingress).
        let mut call = ulaw_alaw_call();
        let tap = Tap::default();
        call.add_egress_fork(true, Box::new(tap.clone()));
        let mut writer = attach(&mut call, 8_000);
        writer.push_wire(&interleaved(9_000, 9_000, 160));
        call.b_to_a.tick_split(&mut out);
        assert!(tap.0.lock().expect("tap").is_empty());
    }

    #[test]
    fn a_takeover_ends_with_the_same_detach_as_a_split_and_the_forks_come_off_by_tag() {
        let mut call = ulaw_alaw_call();
        let _writer = take_over(&mut call, 8_000, 8_000, 9_000);
        let generation = call.b_to_a.split.as_ref().expect("isolated").epoch.clone();
        let issued = generation.load(std::sync::atomic::Ordering::Acquire);
        assert_eq!(call.end_split(issued, "takeover"), DetachOutcome::Lifted);
        assert!(!call.is_split());
        let mut out = Vec::new();
        call.b_to_a.tick_split(&mut out);
        assert!(out.is_empty());
    }

    fn registry_with_mailbox(capacity: usize) -> (MediaRegistry, flume::Receiver<MediaInput>) {
        let registry = MediaRegistry::default();
        let (mailbox, inbox) = flume::bounded(capacity);
        registry.calls.insert(
            "stub".to_string(),
            CallHandle {
                mailbox,
                endpoints: [
                    siphon_rtp_datapath::EndpointId(1),
                    siphon_rtp_datapath::EndpointId(2),
                ],
                rtcp_endpoints: Vec::new(),
                task: tokio::spawn(std::future::pending::<()>()),
                relay_only: false,
                secure_leg: None,
                near_secure_leg: None,
            },
        );
        (registry, inbox)
    }

    #[tokio::test(start_paused = true)]
    async fn a_control_to_a_full_mailbox_that_is_never_drained_is_reported_not_dropped() {
        let (registry, _unread) = registry_with_mailbox(1);
        assert!(registry.control("stub", MediaControl::Silence(false)));
        assert!(
            !registry.control(
                "stub",
                MediaControl::SplitDetach {
                    epoch: 0,
                    tag: String::new(),
                    stop_plays: false,
                    reply: None,
                }
            ),
            "try_send loses a control into a full mailbox"
        );
        let outcome = registry
            .control_confirmed(
                "stub",
                vec![MediaControl::SplitDetach {
                    epoch: 0,
                    tag: String::new(),
                    stop_plays: false,
                    reply: None,
                }],
            )
            .await;
        assert_eq!(outcome, Err(super::ConfirmError::TimedOut));
    }

    #[tokio::test(start_paused = true)]
    async fn a_confirmed_control_waits_for_room_and_returns_once_the_actor_applied_it() {
        let (registry, inbox) = registry_with_mailbox(1);
        assert!(registry.control("stub", MediaControl::Silence(false)));
        let actor = tokio::spawn(async move {
            // Slow to start reading, then applies everything in order, as the real actor does.
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let mut applied = Vec::new();
            while let Ok(MediaInput::Control(control)) = inbox.recv_async().await {
                match control {
                    MediaControl::Barrier { reply } => {
                        let _ = reply.send(());
                        break;
                    }
                    MediaControl::SplitDetach { .. } => applied.push("detach"),
                    MediaControl::Silence(_) => applied.push("silence"),
                    _ => applied.push("other"),
                }
            }
            applied
        });
        let outcome = registry
            .control_confirmed(
                "stub",
                vec![MediaControl::SplitDetach {
                    epoch: 0,
                    tag: String::new(),
                    stop_plays: false,
                    reply: None,
                }],
            )
            .await;
        assert_eq!(outcome, Ok(()));
        assert_eq!(actor.await.expect("actor"), vec!["silence", "detach"]);
    }

    #[tokio::test]
    async fn a_confirmed_control_to_no_actor_or_a_gone_one_is_an_error() {
        let registry = MediaRegistry::default();
        assert_eq!(
            registry.control_confirmed("nobody", Vec::new()).await,
            Err(super::ConfirmError::NoActor)
        );
        let (registry, inbox) = registry_with_mailbox(4);
        drop(inbox);
        assert_eq!(
            registry
                .control_confirmed(
                    "stub",
                    vec![MediaControl::SplitDetach {
                        epoch: 0,
                        tag: String::new(),
                        stop_plays: false,
                        reply: None,
                    }]
                )
                .await,
            Err(super::ConfirmError::Gone)
        );
    }
}
