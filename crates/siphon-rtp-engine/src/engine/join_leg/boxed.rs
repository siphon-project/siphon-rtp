//! The join's large futures, built on the heap by a frame of their own.
//!
//! `join_leg`, the end of a join and the interception install hold large state. Awaiting them inline
//! (or boxing them at the call site) builds the whole future in the caller's frame first, and in a
//! debug build that frame is shared by every verb: the control dispatch and the teardown sit under
//! tests that run close to a thread's default stack. A call through these constructors keeps the
//! caller's frame as it was.

use std::future::Future;
use std::pin::Pin;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, JoinEndReason, JoinedLeg};

use super::super::{ClientId, Engine};
use crate::media_pipeline::FinalCallQuality;

pub(in crate::engine) type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    #[inline(never)]
    pub(in crate::engine) fn join_leg_boxed<'a>(
        &'a self,
        client: ClientId,
        call_id: &'a str,
        from_tag: &'a str,
        lender: &'a JoinedLeg,
    ) -> Boxed<'a, CmdResult> {
        Box::pin(self.join_leg(client, call_id, from_tag, lender))
    }

    #[inline(never)]
    pub(in crate::engine) fn unjoin_leg_boxed<'a>(
        &'a self,
        client: ClientId,
        call_id: &'a str,
        from_tag: &'a str,
    ) -> Boxed<'a, CmdResult> {
        Box::pin(self.unjoin_leg(client, call_id, from_tag))
    }

    #[inline(never)]
    pub(in crate::engine) fn end_join_of_boxed<'a>(
        &'a self,
        call_id: &'a str,
        reason: JoinEndReason,
    ) -> Boxed<'a, ()> {
        Box::pin(self.end_join_of(call_id, reason))
    }

    #[inline(never)]
    pub(in crate::engine) fn lent_quality_boxed<'a>(
        &'a self,
        call_id: &'a str,
        timeout: std::time::Duration,
    ) -> Boxed<'a, Option<FinalCallQuality>> {
        Box::pin(self.lent_quality(call_id, timeout))
    }

    #[inline(never)]
    pub(in crate::engine) fn install_joined_x3_boxed<'a>(
        &'a self,
        call_id: &'a str,
        own: &'a [super::super::intercept::X3TapSource],
    ) -> Boxed<'a, Result<(), String>> {
        Box::pin(self.install_joined_x3(call_id, own))
    }

    #[inline(never)]
    pub(in crate::engine) fn clear_joined_x3_boxed<'a>(
        &'a self,
        call_id: &'a str,
    ) -> Boxed<'a, bool> {
        Box::pin(self.clear_joined_x3(call_id))
    }
}
