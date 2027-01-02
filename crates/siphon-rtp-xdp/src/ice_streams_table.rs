//! The lifecycle of a tracked ICE flow's `ICE_STREAMS` entry (docs/security-and-nat.md §4 layer 4,
//! "a later nomination"): created with the flow, removed with it, never left behind.
//!
//! The kernel program only updates an entry; it never creates one. Every write to `FLOWS` goes through
//! [`Loader::set_flow`](crate::Loader::set_flow) and [`Loader::remove_flow`](crate::Loader::remove_flow),
//! and both run the rules here, so the entries are exactly the flows installed with
//! [`FlowAction::ice_track_streams`] set. The maps are not pinned: a restart starts with empty ones, and
//! an HA restore reinstalls its flows through the same two calls.

use aya::maps::{HashMap as AyaHashMap, MapData, MapError};
use aya::Pod;
use siphon_rtp_ebpf_common::{ice_streams::IceStreams, FlowAction, FlowKey};

use crate::{Loader, PodAction, PodKey, XdpError};

/// `#[repr(transparent)]` POD wrapper so [`IceStreams`] can value an aya map.
/// Safety: it wraps a `#[repr(C)]` all-integer POD with explicit padding, so every bit pattern is valid.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub(crate) struct PodStreams(IceStreams);
unsafe impl Pod for PodStreams {}

/// The `ICE_STREAMS` map, and the `FLOWS` entry it belongs to, as the lifecycle needs them.
pub(crate) trait IceStreamsTable {
    /// `key`'s flow as the kernel has it now.
    fn flow(&self, key: FlowKey) -> Result<Option<FlowAction>, XdpError>;
    /// Whether `key` has an entry.
    fn contains(&self, key: FlowKey) -> Result<bool, XdpError>;
    /// Write `streams` as `key`'s entry, creating it if absent.
    fn write(&mut self, key: FlowKey, streams: IceStreams) -> Result<(), XdpError>;
    /// Remove `key`'s entry; an absent one is not an error.
    fn remove(&mut self, key: FlowKey) -> Result<(), XdpError>;
}

/// Before `action` is written for `key`: a tracked flow gets an empty entry if it has none, so the
/// kernel finds one from the first packet. An existing entry is kept as it is: a flow is rewritten on
/// every adoption and rule change, and what the kernel learned on the path must survive that.
/// Returns whether it created the entry, so a failed write can take it back ([`after_set_flow`]).
pub(crate) fn before_set_flow(
    table: &mut impl IceStreamsTable,
    key: FlowKey,
    action: &mut FlowAction,
) -> Result<bool, XdpError> {
    if action.ice_pending_budget != 0 {
        action.ice_pending_budget = carried_budget(table.flow(key)?.as_ref(), action);
    }
    if action.ice_track_streams != 0 && !table.contains(key)? {
        table.write(key, IceStreams::default())?;
        return Ok(true);
    }
    Ok(false)
}

/// The pending-source budget a rewrite of a flow may carry (docs/security-and-nat.md §4 layer 4):
/// at most what the kernel has left for the same proposed source, and nothing for any other. A
/// rewrite (an adoption, a rule change, the ICE flag) writes back the action it read, and the kernel
/// may have counted the budget down since; carrying the read value would hand the source fresh
/// copies on every rewrite. Only [`Loader::grant_ice_pending`] raises it.
pub(crate) fn carried_budget(current: Option<&FlowAction>, action: &FlowAction) -> u8 {
    match current {
        Some(current)
            if current.ice_pending_ipv4 == action.ice_pending_ipv4
                && current.ice_pending_port == action.ice_pending_port =>
        {
            action.ice_pending_budget.min(current.ice_pending_budget)
        }
        _ => 0,
    }
}

/// `current` with its pending source set to `pending` and `budget` copies granted, or cleared with
/// `None`. The one way a budget rises: each grant is for a proposal, which only a fresh
/// authenticated nominating check makes.
pub(crate) fn granted(
    mut current: FlowAction,
    pending: Option<(u32, u16)>,
    budget: u8,
) -> FlowAction {
    match pending {
        Some((ipv4, port)) => {
            current.ice_pending_ipv4 = ipv4;
            current.ice_pending_port = port;
            current.ice_pending_budget = budget;
        }
        None => {
            current.ice_pending_ipv4 = 0;
            current.ice_pending_port = 0;
            current.ice_pending_budget = 0;
        }
    }
    current
}

/// After `action` was written for `key` (`inserted`): a flow that no longer tracks its streams loses
/// its entry. If the write failed, an entry [`before_set_flow`] `created` for it is taken back, so no
/// entry is left for a flow the kernel does not have; the write's error is returned.
pub(crate) fn after_set_flow(
    table: &mut impl IceStreamsTable,
    key: FlowKey,
    action: &FlowAction,
    created: bool,
    inserted: Result<(), XdpError>,
) -> Result<(), XdpError> {
    if let Err(error) = inserted {
        if created {
            table.remove(key)?;
        }
        return Err(error);
    }
    if action.ice_track_streams == 0 {
        table.remove(key)?;
    }
    Ok(())
}

/// After `key`'s flow is removed: its entry goes with it.
pub(crate) fn after_remove_flow(
    table: &mut impl IceStreamsTable,
    key: FlowKey,
) -> Result<(), XdpError> {
    table.remove(key)
}

impl Loader {
    /// Set `key`'s proposed source to `pending` (host-order IPv4 and port) with `budget` copies up to
    /// userspace, or clear it with `None`: the only write that raises the budget
    /// ([`carried_budget`]). `Ok(false)` when `key` has no flow.
    pub fn grant_ice_pending(
        &mut self,
        key: FlowKey,
        pending: Option<(u32, u16)>,
        budget: u8,
    ) -> Result<bool, XdpError> {
        let Some(current) = self.flow(key)? else {
            return Ok(false);
        };
        self.flows()?
            .insert(PodKey(key), PodAction(granted(current, pending, budget)), 0)
            .map_err(|error| XdpError::Map {
                map: "FLOWS",
                detail: error.to_string(),
            })?;
        Ok(true)
    }

    /// The RTP streams the kernel keeps for a tracked ICE flow's path (`ICE_STREAMS`), or `Ok(None)`
    /// when `key` has no entry. Read when a later nomination's move is judged.
    pub fn ice_streams(&self, key: FlowKey) -> Result<Option<IceStreams>, XdpError> {
        let streams: AyaHashMap<_, PodKey, PodStreams> =
            AyaHashMap::try_from(self.ebpf.map("ICE_STREAMS").ok_or_else(|| XdpError::Map {
                map: "ICE_STREAMS",
                detail: "missing".to_string(),
            })?)
            .map_err(|error| XdpError::Map {
                map: "ICE_STREAMS",
                detail: error.to_string(),
            })?;
        match streams.get(&PodKey(key), 0) {
            Ok(value) => Ok(Some(value.0)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(error) => Err(XdpError::Map {
                map: "ICE_STREAMS",
                detail: error.to_string(),
            }),
        }
    }

    /// Replace a tracked ICE flow's stream table with `streams`: what the shared engine holds once it
    /// resets the path's streams (a committed move keeps only the stream that committed it).
    pub fn set_ice_streams(&mut self, key: FlowKey, streams: IceStreams) -> Result<(), XdpError> {
        IceStreamsTable::write(self, key, streams)
    }

    fn ice_streams_map(
        &mut self,
    ) -> Result<AyaHashMap<&mut MapData, PodKey, PodStreams>, XdpError> {
        AyaHashMap::try_from(
            self.ebpf
                .map_mut("ICE_STREAMS")
                .ok_or_else(|| XdpError::Map {
                    map: "ICE_STREAMS",
                    detail: "missing".to_string(),
                })?,
        )
        .map_err(|error| XdpError::Map {
            map: "ICE_STREAMS",
            detail: error.to_string(),
        })
    }
}

impl IceStreamsTable for Loader {
    fn flow(&self, key: FlowKey) -> Result<Option<FlowAction>, XdpError> {
        Loader::flow(self, key)
    }

    fn contains(&self, key: FlowKey) -> Result<bool, XdpError> {
        Ok(self.ice_streams(key)?.is_some())
    }

    fn write(&mut self, key: FlowKey, streams: IceStreams) -> Result<(), XdpError> {
        self.ice_streams_map()?
            .insert(PodKey(key), PodStreams(streams), 0)
            .map_err(|error| XdpError::Map {
                map: "ICE_STREAMS",
                detail: error.to_string(),
            })
    }

    fn remove(&mut self, key: FlowKey) -> Result<(), XdpError> {
        match self.ice_streams_map()?.remove(&PodKey(key)) {
            Ok(()) => Ok(()),
            // The kernel reports a missing key as `ENOENT` on `bpf_map_delete_elem`.
            Err(MapError::KeyNotFound) => Ok(()),
            Err(MapError::SyscallError(error))
                if error.io_error.raw_os_error() == Some(libc::ENOENT) =>
            {
                Ok(())
            }
            Err(error) => Err(XdpError::Map {
                map: "ICE_STREAMS",
                detail: error.to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use siphon_rtp_ebpf_common::ice_streams::{ice_stream_update, IceStreamUpdate};

    use super::*;

    /// `FLOWS` and `ICE_STREAMS` as the loader writes them, and the kernel's update of the second.
    #[derive(Default)]
    struct Maps {
        flows: HashMap<(u32, u16), FlowAction>,
        streams: HashMap<(u32, u16), IceStreams>,
    }

    impl IceStreamsTable for Maps {
        fn flow(&self, key: FlowKey) -> Result<Option<FlowAction>, XdpError> {
            Ok(self.flows.get(&(key.local_ipv4, key.local_port)).copied())
        }
        fn contains(&self, key: FlowKey) -> Result<bool, XdpError> {
            Ok(self.streams.contains_key(&(key.local_ipv4, key.local_port)))
        }
        fn write(&mut self, key: FlowKey, streams: IceStreams) -> Result<(), XdpError> {
            self.streams
                .insert((key.local_ipv4, key.local_port), streams);
            Ok(())
        }
        fn remove(&mut self, key: FlowKey) -> Result<(), XdpError> {
            self.streams.remove(&(key.local_ipv4, key.local_port));
            Ok(())
        }
    }

    impl Maps {
        /// What `Loader::set_flow` does.
        fn set_flow(&mut self, key: FlowKey, action: FlowAction) {
            self.try_set_flow(key, action, Ok(())).expect("set");
        }
        /// What `Loader::set_flow` does when the `FLOWS` insert returns `insert`.
        fn try_set_flow(
            &mut self,
            key: FlowKey,
            mut action: FlowAction,
            insert: Result<(), XdpError>,
        ) -> Result<(), XdpError> {
            let created = before_set_flow(self, key, &mut action)?;
            if insert.is_ok() {
                self.flows.insert((key.local_ipv4, key.local_port), action);
            }
            after_set_flow(self, key, &action, created, insert)
        }
        /// What `Loader::remove_flow` does.
        fn remove_flow(&mut self, key: FlowKey) {
            self.flows.remove(&(key.local_ipv4, key.local_port));
            after_remove_flow(self, key).expect("remove");
        }
        /// What the kernel does with an accepted RTP datagram on a tracked flow: update, never create.
        fn carry(&mut self, key: FlowKey, ssrc: u32, sequence: u16) -> Option<IceStreamUpdate> {
            let action = self.flows.get(&(key.local_ipv4, key.local_port))?;
            if action.ice == 0 || action.ice_track_streams == 0 {
                return None;
            }
            let streams = self.streams.get_mut(&(key.local_ipv4, key.local_port))?;
            Some(ice_stream_update(streams, ssrc, sequence))
        }
        /// Every stream entry belongs to an installed flow that tracks its streams.
        fn no_orphans(&self) -> bool {
            self.streams.keys().all(|key| {
                self.flows
                    .get(key)
                    .is_some_and(|action| action.ice_track_streams != 0)
            })
        }
    }

    fn key(port: u16) -> FlowKey {
        FlowKey {
            local_ipv4: u32::from_ne_bytes([192, 0, 2, 1]),
            local_port: port.to_be(),
            _pad: 0,
        }
    }

    fn action(tracked: bool) -> FlowAction {
        FlowAction {
            kind: siphon_rtp_ebpf_common::action::FORWARD,
            latch_policy: 0,
            source_kind: 0,
            source_prefix: 0,
            source_ipv4: 0,
            out_ipv4: 0,
            out_local_ipv4: 0,
            out_port: 0,
            out_src_port: 0,
            latched_ipv4: 0,
            latched_ssrc: 0,
            latched_port: 0,
            latch_valid: 0,
            ice: 1,
            redirect_queue: 0,
            rtcp_to_userspace: 0,
            reserved: [0; 3],
            superseded_until_ns: 0,
            ice_pending_ipv4: 0,
            ice_pending_port: 0,
            ice_pending_budget: 0,
            ice_track_streams: u8::from(tracked),
        }
    }

    /// What `Loader::grant_ice_pending` does.
    fn grant(maps: &mut Maps, key: FlowKey, pending: Option<(u32, u16)>, budget: u8) {
        let index = (key.local_ipv4, key.local_port);
        let current = maps.flows[&index];
        maps.flows.insert(index, granted(current, pending, budget));
    }

    /// What the kernel's `ice_refused` does with one refused datagram from `source`.
    fn refused_copy(maps: &mut Maps, key: FlowKey, source: (u32, u16)) -> bool {
        let action = maps
            .flows
            .get_mut(&(key.local_ipv4, key.local_port))
            .expect("flow");
        let pending = (action.ice_pending_budget != 0)
            .then_some((action.ice_pending_ipv4, action.ice_pending_port));
        if !siphon_rtp_ebpf_common::ice_streams::ice_move_pending_from(pending, source.0, source.1)
        {
            return false;
        }
        match siphon_rtp_ebpf_common::ice_streams::ice_pending_admit(action.ice_pending_budget) {
            Some(left) => {
                action.ice_pending_budget = left;
                true
            }
            None => false,
        }
    }

    const PROPOSED: (u32, u16) = (u32::from_be_bytes([198, 51, 100, 20]), 41_000);

    #[test]
    fn a_rewrite_never_gives_the_proposed_source_back_copies_it_used() {
        let mut maps = Maps::default();
        maps.set_flow(key(30_000), action(true));
        grant(&mut maps, key(30_000), Some(PROPOSED), 8);
        // Userspace reads the flow (budget 8) to rewrite it, e.g. to adopt a source...
        let read = maps.flows[&(key(30_000).local_ipv4, key(30_000).local_port)];
        // ...while the kernel sends five copies up.
        for _ in 0..5 {
            assert!(refused_copy(&mut maps, key(30_000), PROPOSED));
        }
        maps.set_flow(key(30_000), read);
        let left = maps.flows[&(key(30_000).local_ipv4, key(30_000).local_port)];
        assert_eq!(
            left.ice_pending_budget, 3,
            "the rewrite keeps what the kernel left"
        );
        let copies = (0..100)
            .filter(|_| refused_copy(&mut maps, key(30_000), PROPOSED))
            .count();
        assert_eq!(copies, 3);
        // Positive control: a grant, and only a grant, restores the budget.
        grant(&mut maps, key(30_000), Some(PROPOSED), 8);
        let copies = (0..100)
            .filter(|_| refused_copy(&mut maps, key(30_000), PROPOSED))
            .count();
        assert_eq!(copies, 8);
    }

    #[test]
    fn a_rewrite_cannot_introduce_or_redirect_a_pending_source() {
        let mut maps = Maps::default();
        maps.set_flow(key(30_000), action(true));
        // No grant: a rewrite carrying a budget carries none.
        let mut forged = action(true);
        forged.ice_pending_ipv4 = PROPOSED.0;
        forged.ice_pending_port = PROPOSED.1;
        forged.ice_pending_budget = 8;
        maps.set_flow(key(30_000), forged);
        assert!(!refused_copy(&mut maps, key(30_000), PROPOSED));
        // A grant for one source gives another nothing through a rewrite.
        grant(&mut maps, key(30_000), Some(PROPOSED), 8);
        let mut other = forged;
        other.ice_pending_port = 41_001;
        maps.set_flow(key(30_000), other);
        assert!(!refused_copy(&mut maps, key(30_000), (PROPOSED.0, 41_001)));
        assert!(!refused_copy(&mut maps, key(30_000), PROPOSED));
        // A rewrite may lower the budget, and clearing the grant ends the copies.
        grant(&mut maps, key(30_000), Some(PROPOSED), 8);
        let mut lowered = forged;
        lowered.ice_pending_budget = 1;
        maps.set_flow(key(30_000), lowered);
        assert!(refused_copy(&mut maps, key(30_000), PROPOSED));
        assert!(!refused_copy(&mut maps, key(30_000), PROPOSED));
        grant(&mut maps, key(30_000), Some(PROPOSED), 8);
        grant(&mut maps, key(30_000), None, 8);
        assert!(!refused_copy(&mut maps, key(30_000), PROPOSED));
    }

    fn insert_failed() -> Result<(), XdpError> {
        Err(XdpError::Map {
            map: "FLOWS",
            detail: "injected".to_string(),
        })
    }

    #[test]
    fn a_failed_flow_write_takes_back_the_stream_entry_it_created() {
        let mut maps = Maps::default();
        assert!(maps
            .try_set_flow(key(30_000), action(true), insert_failed())
            .is_err());
        assert!(maps.flows.is_empty());
        assert!(
            maps.streams.is_empty(),
            "no entry for a flow the kernel does not have"
        );
        // A failed rewrite of an installed tracked flow keeps the entry it already had, and what the
        // kernel learned in it.
        maps.set_flow(key(30_000), action(true));
        maps.carry(key(30_000), 0xA, 7);
        assert!(maps
            .try_set_flow(key(30_000), action(true), insert_failed())
            .is_err());
        assert_eq!(
            maps.streams[&(key(30_000).local_ipv4, key(30_000).local_port)].count,
            1
        );
        assert!(maps.no_orphans());
    }

    #[test]
    fn a_tracked_flow_gets_an_entry_and_an_untracked_one_none() {
        let mut maps = Maps::default();
        maps.set_flow(key(30_000), action(true));
        maps.set_flow(key(30_002), action(false));
        assert!(maps.contains(key(30_000)).expect("read"));
        assert!(!maps.contains(key(30_002)).expect("read"));
        // The kernel finds the entry for the tracked flow and updates it; the untracked one has none.
        assert_eq!(
            maps.carry(key(30_000), 0xA, 1),
            Some(IceStreamUpdate::Learned)
        );
        assert_eq!(maps.carry(key(30_002), 0xA, 1), None);
    }

    #[test]
    fn rewriting_a_tracked_flow_keeps_what_the_kernel_learned() {
        let mut maps = Maps::default();
        maps.set_flow(key(30_000), action(true));
        maps.carry(key(30_000), 0xA, 500);
        // An adoption or rule change rewrites the flow; the path's streams are untouched.
        maps.set_flow(key(30_000), action(true));
        let streams = maps.streams[&(key(30_000).local_ipv4, key(30_000).local_port)];
        assert_eq!(
            (streams.count, streams.ssrcs[0], streams.sequences[0]),
            (1, 0xA, 500)
        );
    }

    #[test]
    fn no_entry_outlives_its_flow_through_untracking_and_teardown() {
        let mut maps = Maps::default();
        for port in (30_000..30_020).step_by(2) {
            maps.set_flow(key(port), action(true));
            maps.carry(key(port), 0xA, 1);
        }
        assert_eq!(
            maps.streams.len(),
            10,
            "positive control: every tracked flow has an entry"
        );
        // Untracked in place (an authority change away from media), then torn down.
        maps.set_flow(key(30_000), action(false));
        assert!(!maps.contains(key(30_000)).expect("read"));
        assert!(maps.no_orphans());
        for port in (30_000..30_020).step_by(2) {
            maps.remove_flow(key(port));
        }
        assert!(maps.streams.is_empty());
        assert!(maps.flows.is_empty());
        // Removing an endpoint twice (teardown racing a removal) is not an error and leaves nothing.
        maps.remove_flow(key(30_000));
        assert!(maps.streams.is_empty());
    }

    #[test]
    fn a_restart_or_ha_restore_leaves_exactly_the_reinstalled_tracked_flows() {
        // Before: three tracked flows, one untracked, with learned streams.
        let mut before = Maps::default();
        before.set_flow(key(30_000), action(true));
        before.set_flow(key(30_002), action(true));
        before.set_flow(key(30_004), action(true));
        before.set_flow(key(30_006), action(false));
        before.carry(key(30_000), 0xA, 9);
        // The maps are not pinned: a restart, or the node taking over, starts with empty ones and
        // reinstalls the flows it restores, here all but one call that ended meanwhile.
        let mut after = Maps::default();
        after.set_flow(key(30_000), action(true));
        after.set_flow(key(30_004), action(true));
        after.set_flow(key(30_006), action(false));
        assert!(after.no_orphans());
        let mut kept: Vec<_> = after
            .streams
            .keys()
            .map(|(_, port)| u16::from_be(*port))
            .collect();
        kept.sort_unstable();
        assert_eq!(kept, vec![30_000, 30_004]);
        // A restored path starts empty: it learns its streams again from the media that follows.
        assert_eq!(
            after.carry(key(30_000), 0xA, 10),
            Some(IceStreamUpdate::Learned)
        );
    }
}
