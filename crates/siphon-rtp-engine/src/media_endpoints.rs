//! The engine's live media endpoints, by bound address: the one list the built-in TURN server asks
//! before it relays to a loopback or private peer (RFC 8656 §21, docs/security-and-nat.md §11 R3).
//!
//! A TURN-only client on the engine's own network reaches the engine's media port through a relayed
//! candidate, and that port is on an address the TURN peer denylist refuses. The registry is what
//! lets the server accept exactly those ports and nothing else on the host: an endpoint is entered
//! when [`Engine`](crate::Engine) allocates it (`alloc_endpoints`, or the snapshot restore that
//! re-binds it) and leaves on the single release funnel (`release_endpoint`), so an address is live
//! for as long as a call holds its socket and not a moment longer.
//!
//! The per-packet read, [`OwnMediaEndpoints::is_live_media_endpoint`], is one sharded-map lookup. It is
//! not lock-free: `DashSet::contains` takes a shard read lock, held for the lookup alone and never
//! across an `.await`, which is the registry pattern used throughout the engine. It allocates
//! nothing.
//!
//! An endpoint is entered under every address a peer can name for it: its bound address when that
//! is not a wildcard (matching it by port alone would let a client aim the relay at that port on any
//! private host), and the address its own interface advertises for media (the `c=` / ICE host
//! candidate a peer is told), which differs from the bound one behind NAT or on a wildcard bind.
//! Both carry the socket's port. Never another interface's advertised address: behind a shared NAT
//! address with port forwarding that pair can be a different host. An endpoint with neither (a
//! wildcard bind advertising nothing) is not entered. Addresses are held canonicalised, so an
//! IPv4-mapped spelling and the plain IPv4 one are the same key.
//!
//! **Call tags.** A call that was offered with a `turn_tag` is also entered by that tag
//! ([`MediaEndpointRegistry::bind_call`]): the endpoints of every leg of the call, so the TURN server
//! can bind a credential to one call (RFC 8656 §21, docs/security-and-nat.md §11). The tag is
//! claimed by one call at a time, carries a generation that changes whenever a replacement of the
//! same call-id takes it, and keeps existing, empty, after its endpoints are released: a bound
//! allocation must see "nothing" rather than fall back to the node's endpoints. It leaves only
//! through [`MediaEndpointRegistry::unbind_call`] on the call's teardown.
//!
//! **A tag is single-use.** A tag a call has held is *retired* when the call ends and stays taken
//! for the retention window: no call under another call-id can claim it, so a credential minted for
//! the first call can never be handed to the second by reusing the name (RFC 8656 §21). The window
//! runs on the datapath's logical clock; a time-ordered queue and a map hold the retired tags, pruned
//! on every claim and by [`MediaEndpointRegistry::prune_tags`] on the daemon's tick. A replacement of
//! the same call-id may take its own tag back, as a new generation.
//!
//! **One critical section.** Binding, unbinding and releasing an endpoint run under one mutex, never
//! held across an `.await`, so for one call they land in some order and each leaves the registry
//! consistent whichever it is. The per-packet reads never take it. Cleanup is qualified by the
//! creation (`Call::instance`) that made the entry, so the end of one creation of a call-id cannot
//! remove what another has since bound.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use siphon_rtp_datapath::{Endpoint, EndpointId};
use siphon_rtp_turn::OwnMediaEndpoints;

/// The live media endpoints of one engine.
#[derive(Debug, Default)]
pub struct MediaEndpointRegistry {
    /// The addresses each live endpoint is entered under (its bound address, or for a wildcard bind
    /// each advertised address), so a release (which only has the id) removes exactly what
    /// `register` added.
    bound: DashMap<EndpointId, Vec<SocketAddr>>,
    /// The addresses a peer can name, each with how many endpoints hold it, for the per-packet lookup.
    addresses: DashMap<SocketAddr, usize>,
    /// How many live endpoints sit on each IP, for [`OwnMediaEndpoints::hosts_media_on`].
    per_ip: DashMap<IpAddr, usize>,
    /// The calls that carry a TURN tag, by tag.
    tagged: DashMap<String, TaggedCall>,
    /// The tag of each tagged call, by call key.
    tag_of_call: DashMap<String, String>,
    /// The tag each tagged endpoint belongs to, so a release (which only has the id) strips exactly
    /// that endpoint from its call.
    endpoint_tag: DashMap<EndpointId, String>,
    /// The generation the next claim of a tag gets.
    next_generation: AtomicU64,
    /// Serialises every change to the tag tables and holds the retired tags.
    book: Mutex<TagBook>,
    /// How many logical ticks a retired tag stays taken. Set once at start.
    retention_ticks: AtomicU64,
}

/// What a tag's retirement costs: how long the daemon's default keeps a tag taken, in ticks (one
/// per second in the daemon).
pub const DEFAULT_TAG_RETENTION_TICKS: u64 = 86_400;

/// The tags that have been held and are still taken.
#[derive(Debug, Default)]
struct TagBook {
    retired: HashMap<String, Retired>,
    /// `(until, tag)` in the order they were retired, which is the order they expire.
    queue: VecDeque<(u64, String)>,
}

#[derive(Debug)]
struct Retired {
    /// The call key that held the tag.
    call: String,
    /// The tick the tag is free again.
    until: u64,
}

impl TagBook {
    /// Forget every tag whose window has ended.
    fn prune(&mut self, now: u64) {
        while let Some((until, _)) = self.queue.front() {
            if *until > now {
                break;
            }
            if let Some((until, tag)) = self.queue.pop_front() {
                // A reclaim replaced the record: its own queue entry will expire it.
                if self
                    .retired
                    .get(&tag)
                    .is_some_and(|record| record.until == until)
                {
                    self.retired.remove(&tag);
                }
            }
        }
    }
}

/// One call that carries a TURN tag.
#[derive(Debug)]
struct TaggedCall {
    /// Changes whenever a different call, or a replacement of the same call-id, claims the tag.
    generation: u64,
    /// The call key that holds the tag.
    call: String,
    /// The creation of the call (`Call::instance`), so a teardown of an earlier creation of the
    /// call-id cannot release the replacement's tag.
    instance: u64,
    /// The call's endpoints that are live now.
    endpoints: Vec<EndpointId>,
    /// The addresses those endpoints are entered under (canonical), for the per-packet check.
    addresses: Vec<SocketAddr>,
}

/// Why a call could not take its TURN tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallBindError {
    /// Another live call holds the tag (`turn-tag-in-use`).
    #[error("the tag is held by another live call")]
    InUse,
    /// The call already carries a different tag (`turn-tag-mismatch`).
    #[error("the call already carries a different tag")]
    CallHasOtherTag,
    /// A later creation of the call-id already holds the tag, so this earlier one is stale
    /// (`call-replaced`).
    #[error("a later creation of the call holds the tag")]
    Stale,
}

impl MediaEndpointRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        let registry = Self::default();
        registry
            .retention_ticks
            .store(DEFAULT_TAG_RETENTION_TICKS, Ordering::Relaxed);
        registry
    }

    /// How long a retired TURN tag stays taken, in logical ticks (`--turn-tag-retention`).
    pub fn set_tag_retention_ticks(&self, ticks: u64) {
        self.retention_ticks.store(ticks, Ordering::Relaxed);
    }

    fn book(&self) -> MutexGuard<'_, TagBook> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enter a freshly bound endpoint under its bound address (unless a wildcard) and, when it
    /// differs, under `advertised`, the address its own interface advertises for it (see the module
    /// doc). Registering an id again replaces its earlier entry: the old addresses are removed first,
    /// so nothing of the first registration outlives the release.
    pub fn register(&self, endpoint: Endpoint, advertised: Option<IpAddr>) {
        let port = endpoint.local_addr.port();
        let mut addresses: Vec<SocketAddr> = Vec::new();
        let bound = endpoint.local_addr.ip().to_canonical();
        if !bound.is_unspecified() {
            addresses.push(SocketAddr::new(bound, port));
        }
        if let Some(ip) = advertised.map(|ip| ip.to_canonical()) {
            let address = SocketAddr::new(ip, port);
            if !ip.is_unspecified() && !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        // RFC 8656 §21: a replaced entry must not leave a stale allowance behind.
        self.release(endpoint.id);
        if addresses.is_empty() {
            return;
        }
        self.bound.insert(endpoint.id, addresses.clone());
        for address in addresses {
            *self.addresses.entry(address).or_insert(0) += 1;
            *self.per_ip.entry(address.ip()).or_insert(0) += 1;
        }
    }

    /// Remove an endpoint on its release. Idempotent: an unknown id is ignored.
    pub fn release(&self, id: EndpointId) {
        let _book = self.book();
        let Some((_, addresses)) = self.bound.remove(&id) else {
            return;
        };
        // RFC 8656 §21: the call's own view loses the endpoint with the node's, so a call-bound
        // allocation never reaches a port a finished leg has released. The tag stays, possibly empty.
        if let Some((_, tag)) = self.endpoint_tag.remove(&id) {
            if let Some(mut call) = self.tagged.get_mut(&tag) {
                call.endpoints.retain(|endpoint| *endpoint != id);
                call.addresses
                    .retain(|address| !addresses.contains(address));
            }
        }
        for address in addresses {
            if let Some(mut count) = self.addresses.get_mut(&address) {
                *count = count.saturating_sub(1);
            }
            self.addresses.remove_if(&address, |_, count| *count == 0);
            let ip = address.ip();
            if let Some(mut count) = self.per_ip.get_mut(&ip) {
                *count = count.saturating_sub(1);
            }
            self.per_ip.remove_if(&ip, |_, count| *count == 0);
        }
    }

    /// Enter the call `call` (creation `instance`) under `tag` with `endpoints`, its endpoints right
    /// now: the first claim takes the tag, a later one for the same creation replaces the endpoint
    /// set (a re-offer can add or drop a stream). A later creation of the same call-id takes the tag
    /// over as a new generation, and an allocation pinned to the earlier one reaches nothing of it.
    /// `now` is the logical tick.
    ///
    /// A tag a call has held is retired when the call ends and stays taken for the retention
    /// window: only the same call-id may claim it again.
    ///
    /// # Errors
    /// [`CallBindError::InUse`] when another call holds the tag or held it within the window,
    /// [`CallBindError::CallHasOtherTag`] when `call` is already tagged otherwise,
    /// [`CallBindError::Stale`] when a later creation of `call` already holds it. Nothing changes.
    pub fn bind_call(
        &self,
        call: &str,
        instance: u64,
        tag: &str,
        endpoints: &[EndpointId],
        now: u64,
    ) -> Result<(), CallBindError> {
        let mut book = self.book();
        book.prune(now);
        if let Some(existing) = self.tag_of_call.get(call).map(|held| held.clone()) {
            if existing != tag {
                // A tag an earlier creation of this call-id still holds is superseded by this one.
                let older = self
                    .tagged
                    .get(&existing)
                    .is_some_and(|held| held.call == call && held.instance < instance);
                if !older {
                    return Err(CallBindError::CallHasOtherTag);
                }
                self.remove_tagged(&mut book, &existing, now);
            }
        }
        let mut entry = match self.tagged.entry(tag.to_string()) {
            Entry::Occupied(occupied) => {
                if occupied.get().call != call {
                    return Err(CallBindError::InUse);
                }
                if occupied.get().instance > instance {
                    return Err(CallBindError::Stale);
                }
                occupied.into_ref()
            }
            Entry::Vacant(vacant) => {
                // RFC 8656 §21: a retired tag is not handed to another call inside the window.
                if book
                    .retired
                    .get(tag)
                    .is_some_and(|record| record.until > now && record.call != call)
                {
                    return Err(CallBindError::InUse);
                }
                book.retired.remove(tag);
                vacant.insert(TaggedCall {
                    generation: self.next_generation.fetch_add(1, Ordering::Relaxed) + 1,
                    call: call.to_string(),
                    instance,
                    endpoints: Vec::new(),
                    addresses: Vec::new(),
                })
            }
        };
        if entry.instance != instance {
            entry.instance = instance;
            entry.generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        }
        for old in entry.endpoints.drain(..) {
            self.endpoint_tag.remove(&old);
        }
        entry.addresses.clear();
        for id in endpoints {
            self.endpoint_tag.insert(*id, tag.to_string());
            if let Some(addresses) = self.bound.get(id) {
                entry.endpoints.push(*id);
                entry.addresses.extend(addresses.iter().copied());
            } else {
                // Not entered (released already, or a wildcard bind advertising nothing): nothing
                // to strip later, and a release would never come to remove this index entry.
                self.endpoint_tag.remove(id);
            }
        }
        self.tag_of_call.insert(call.to_string(), tag.to_string());
        Ok(())
    }

    /// Take `tag` out of the live table with every index entry it owns, and retire it.
    fn remove_tagged(&self, book: &mut TagBook, tag: &str, now: u64) {
        let Some((_, held)) = self.tagged.remove(tag) else {
            return;
        };
        for id in &held.endpoints {
            self.endpoint_tag.remove(id);
        }
        self.tag_of_call
            .remove_if(&held.call, |_, held_tag| held_tag == tag);
        let until = now.saturating_add(self.retention_ticks.load(Ordering::Relaxed));
        book.retired.insert(
            tag.to_string(),
            Retired {
                call: held.call,
                until,
            },
        );
        book.queue.push_back((until, tag.to_string()));
    }

    /// Leave the tag of `call`, on its teardown, and retire it. With `Some(instance)` only while the
    /// tag is still held by that creation of the call, so the end of a replaced call cannot take the
    /// replacement's tag whatever order the two land in. Idempotent: an untagged or unknown call is
    /// ignored.
    pub fn unbind_call(&self, call: &str, instance: Option<u64>, now: u64) {
        let mut book = self.book();
        book.prune(now);
        let Some(tag) = self.tag_of_call.get(call).map(|held| held.clone()) else {
            return;
        };
        let matches = self.tagged.get(&tag).is_some_and(|held| {
            held.call == call && instance.is_none_or(|wanted| held.instance == wanted)
        });
        if matches {
            self.remove_tagged(&mut book, &tag, now);
        }
    }

    /// Forget the retired tags whose window has ended (the daemon's tick).
    pub fn prune_tags(&self, now: u64) {
        self.book().prune(now);
    }

    /// How many retired tags are still taken.
    #[must_use]
    pub fn retired_tag_count(&self) -> usize {
        self.book().retired.len()
    }

    /// The tag `call` carries, if any.
    #[must_use]
    pub fn call_tag(&self, call: &str) -> Option<String> {
        self.tag_of_call.get(call).map(|tag| tag.clone())
    }

    /// The tag `call` carries and the creation of the call that holds it.
    #[must_use]
    pub fn call_registration(&self, call: &str) -> Option<(String, u64)> {
        let tag = self.call_tag(call)?;
        let instance = self.tagged.get(&tag)?.instance;
        Some((tag, instance))
    }

    /// The call key that holds `tag` now, or held it within the retention window.
    #[must_use]
    pub fn tag_holder(&self, tag: &str, now: u64) -> Option<String> {
        if let Some(held) = self.tagged.get(tag) {
            return Some(held.call.clone());
        }
        self.book()
            .retired
            .get(tag)
            .filter(|record| record.until > now)
            .map(|record| record.call.clone())
    }

    /// How many tags are held.
    #[must_use]
    pub fn tag_count(&self) -> usize {
        self.tagged.len()
    }

    /// How many endpoints are live.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bound.len()
    }

    /// Whether no endpoint is live.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bound.is_empty()
    }
}

impl OwnMediaEndpoints for MediaEndpointRegistry {
    fn hosts_media_on(&self, ip: IpAddr) -> bool {
        self.per_ip.contains_key(&ip.to_canonical())
    }

    fn is_live_media_endpoint(&self, endpoint: SocketAddr) -> bool {
        self.addresses.contains_key(&SocketAddr::new(
            endpoint.ip().to_canonical(),
            endpoint.port(),
        ))
    }

    fn call_binding(&self, tag: &str) -> Option<u64> {
        self.tagged.get(tag).map(|held| held.generation)
    }

    fn call_hosts_media_on(&self, tag: &str, generation: u64, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.tagged.get(tag).is_some_and(|held| {
            held.generation == generation && held.addresses.iter().any(|address| address.ip() == ip)
        })
    }

    fn is_call_media_endpoint(&self, tag: &str, generation: u64, endpoint: SocketAddr) -> bool {
        let endpoint = SocketAddr::new(endpoint.ip().to_canonical(), endpoint.port());
        // The call's own set and the node's live set must both hold it: a stale entry in the first
        // can never name a port that has been released and handed to another call.
        self.tagged
            .get(tag)
            .is_some_and(|held| held.generation == generation && held.addresses.contains(&endpoint))
            && self.addresses.contains_key(&endpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn endpoint(id: u64, ip: [u8; 4], port: u16) -> Endpoint {
        Endpoint {
            id: EndpointId(id),
            local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port),
        }
    }

    #[test]
    fn a_registered_endpoint_is_live_until_it_is_released() {
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [127, 0, 0, 1], 30_000);
        assert!(!registry.is_live_media_endpoint(media.local_addr));
        registry.register(media, None);
        assert!(registry.is_live_media_endpoint(media.local_addr));
        assert_eq!(registry.len(), 1);
        registry.release(media.id);
        assert!(!registry.is_live_media_endpoint(media.local_addr));
        assert!(registry.is_empty());
    }

    #[test]
    fn only_the_exact_ip_and_port_pair_is_live() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [127, 0, 0, 1], 30_000), None);
        let same_ip_other_port = SocketAddr::from(([127, 0, 0, 1], 30_001));
        let other_ip_same_port = SocketAddr::from(([127, 0, 0, 2], 30_000));
        assert!(!registry.is_live_media_endpoint(same_ip_other_port));
        assert!(!registry.is_live_media_endpoint(other_ip_same_port));
    }

    #[test]
    fn an_ip_hosts_media_while_any_endpoint_on_it_is_live() {
        let registry = MediaEndpointRegistry::new();
        let first = endpoint(1, [192, 0, 2, 10], 30_000);
        let second = endpoint(2, [192, 0, 2, 10], 30_002);
        registry.register(first, None);
        registry.register(second, None);
        assert!(registry.hosts_media_on(first.local_addr.ip()));
        registry.release(first.id);
        assert!(
            registry.hosts_media_on(second.local_addr.ip()),
            "one still there"
        );
        registry.release(second.id);
        assert!(!registry.hosts_media_on(second.local_addr.ip()));
    }

    #[test]
    fn releasing_twice_or_an_unknown_id_changes_nothing() {
        let registry = MediaEndpointRegistry::new();
        let kept = endpoint(1, [192, 0, 2, 10], 30_000);
        let freed = endpoint(2, [192, 0, 2, 10], 30_002);
        registry.register(kept, None);
        registry.register(freed, None);
        registry.release(freed.id);
        registry.release(freed.id);
        registry.release(EndpointId(99));
        assert!(registry.is_live_media_endpoint(kept.local_addr));
        assert!(registry.hosts_media_on(kept.local_addr.ip()));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn registering_the_same_endpoint_twice_counts_it_once() {
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [192, 0, 2, 10], 30_000);
        registry.register(media, None);
        registry.register(media, None);
        registry.release(media.id);
        assert!(!registry.hosts_media_on(media.local_addr.ip()));
    }

    fn v4(octets: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(octets))
    }

    #[test]
    fn a_wildcard_bound_endpoint_with_no_advertised_address_is_never_live() {
        let registry = MediaEndpointRegistry::new();
        let wildcard = endpoint(1, [0, 0, 0, 0], 30_000);
        registry.register(wildcard, None);
        assert!(registry.is_empty());
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([10, 0, 0, 5], 30_000))));
        assert!(!registry.is_live_media_endpoint(wildcard.local_addr));
    }

    #[test]
    fn a_wildcard_bound_endpoint_is_live_on_its_advertised_address_and_port_only() {
        let registry = MediaEndpointRegistry::new();
        let wildcard = endpoint(1, [0, 0, 0, 0], 30_000);
        registry.register(wildcard, Some(v4([192, 0, 2, 10])));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.hosts_media_on(v4([192, 0, 2, 10])));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_001))));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([10, 0, 0, 5], 30_000))));
        assert!(!registry.is_live_media_endpoint(wildcard.local_addr));
        assert!(!registry.hosts_media_on(v4([10, 0, 0, 5])));
    }

    #[test]
    fn an_unspecified_advertised_address_is_never_entered() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [0, 0, 0, 0], 30_000), Some(v4([0, 0, 0, 0])));
        assert!(registry.is_empty());
    }

    #[test]
    fn a_concrete_bind_behind_nat_is_live_on_its_bound_and_its_advertised_address() {
        let registry = MediaEndpointRegistry::new();
        let behind_nat = endpoint(1, [10, 0, 0, 5], 30_000);
        registry.register(behind_nat, Some(v4([203, 0, 113, 5])));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([10, 0, 0, 5], 30_000))));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([203, 0, 113, 5], 30_000))));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([203, 0, 113, 5], 30_001))));
        registry.release(behind_nat.id);
        assert!(!registry.hosts_media_on(v4([10, 0, 0, 5])));
        assert!(!registry.hosts_media_on(v4([203, 0, 113, 5])));
    }

    #[test]
    fn an_endpoint_is_never_entered_under_another_endpoints_advertised_address() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [0, 0, 0, 0], 30_000), Some(v4([192, 0, 2, 10])));
        registry.register(
            endpoint(2, [0, 0, 0, 0], 30_002),
            Some(v4([198, 51, 100, 7])),
        );
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([198, 51, 100, 7], 30_002))));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([198, 51, 100, 7], 30_000))));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_002))));
    }

    #[test]
    fn releasing_a_wildcard_endpoint_removes_everything_it_added() {
        let registry = MediaEndpointRegistry::new();
        let first = endpoint(1, [0, 0, 0, 0], 30_000);
        let second = endpoint(2, [0, 0, 0, 0], 30_002);
        registry.register(first, Some(v4([192, 0, 2, 10])));
        registry.register(second, Some(v4([192, 0, 2, 10])));
        registry.release(first.id);
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_002))));
        assert!(registry.hosts_media_on(v4([192, 0, 2, 10])));
        registry.release(second.id);
        assert!(registry.is_empty());
        assert!(!registry.hosts_media_on(v4([192, 0, 2, 10])));
    }

    #[test]
    fn re_registering_an_id_replaces_its_addresses_and_release_leaves_nothing() {
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [0, 0, 0, 0], 30_000);
        registry.register(media, Some(v4([192, 0, 2, 10])));
        registry.register(media, Some(v4([198, 51, 100, 7])));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([198, 51, 100, 7], 30_000))));
        registry.release(media.id);
        assert!(registry.is_empty());
        assert!(!registry.hosts_media_on(v4([192, 0, 2, 10])));
        assert!(!registry.hosts_media_on(v4([198, 51, 100, 7])));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([198, 51, 100, 7], 30_000))));
    }

    #[test]
    fn an_ipv4_mapped_spelling_matches_the_plain_ipv4_address_both_ways() {
        let registry = MediaEndpointRegistry::new();
        let mapped_bind = Endpoint {
            id: EndpointId(1),
            local_addr: "[::ffff:192.0.2.10]:30000".parse().unwrap(),
        };
        registry.register(mapped_bind, None);
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.hosts_media_on(v4([192, 0, 2, 10])));
        let mapped_peer: SocketAddr = "[::ffff:192.0.2.10]:30000".parse().unwrap();
        assert!(registry.is_live_media_endpoint(mapped_peer));
        assert!(registry.hosts_media_on(mapped_peer.ip()));
        registry.release(mapped_bind.id);
        assert!(registry.is_empty());
        assert!(!registry.hosts_media_on(v4([192, 0, 2, 10])));

        let plain_bind = endpoint(2, [192, 0, 2, 11], 30_002);
        registry.register(plain_bind, None);
        let mapped_lookup: SocketAddr = "[::ffff:192.0.2.11]:30002".parse().unwrap();
        assert!(registry.is_live_media_endpoint(mapped_lookup));
    }

    fn tagged(registry: &MediaEndpointRegistry, call: &str, tag: &str, ids: &[u64]) {
        let ids: Vec<EndpointId> = ids.iter().map(|id| EndpointId(*id)).collect();
        registry.bind_call(call, 1, tag, &ids, 0).expect("bind");
    }

    #[test]
    fn a_tagged_call_is_live_on_its_own_endpoints_only() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [192, 0, 2, 10], 30_000), None);
        registry.register(endpoint(2, [192, 0, 2, 11], 30_002), None);
        registry.register(endpoint(3, [192, 0, 2, 10], 30_004), None);
        tagged(&registry, "call-a", "tag-a", &[1]);
        tagged(&registry, "call-b", "tag-b", &[2, 3]);
        let generation = registry.call_binding("tag-a").expect("bound");
        assert!(registry.is_call_media_endpoint(
            "tag-a",
            generation,
            SocketAddr::from(([192, 0, 2, 10], 30_000))
        ));
        // Call B's endpoint on the same IP, and on another IP: not call A's.
        for other in [([192, 0, 2, 10], 30_004), ([192, 0, 2, 11], 30_002)] {
            assert!(!registry.is_call_media_endpoint("tag-a", generation, SocketAddr::from(other)));
        }
        assert!(registry.call_hosts_media_on("tag-a", generation, v4([192, 0, 2, 10])));
        assert!(!registry.call_hosts_media_on("tag-a", generation, v4([192, 0, 2, 11])));
        assert_eq!(registry.call_binding("tag-unknown"), None);
        assert!(!registry.is_call_media_endpoint(
            "tag-unknown",
            generation,
            SocketAddr::from(([192, 0, 2, 10], 30_000))
        ));
    }

    #[test]
    fn a_tag_is_held_by_one_call_and_a_call_has_one_tag() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [192, 0, 2, 10], 30_000), None);
        tagged(&registry, "call-a", "tag-a", &[1]);
        assert_eq!(
            registry.bind_call("call-b", 1, "tag-a", &[], 0),
            Err(CallBindError::InUse)
        );
        assert_eq!(
            registry.bind_call("call-a", 1, "tag-b", &[], 0),
            Err(CallBindError::CallHasOtherTag)
        );
        assert_eq!(registry.tag_holder("tag-a", 0).as_deref(), Some("call-a"));
        assert_eq!(registry.call_tag("call-a").as_deref(), Some("tag-a"));
        assert_eq!(registry.call_tag("call-b"), None);
        assert_eq!(registry.tag_count(), 1);
    }

    #[test]
    fn rebinding_the_same_call_replaces_its_endpoints_and_keeps_the_generation() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [192, 0, 2, 10], 30_000), None);
        registry.register(endpoint(2, [192, 0, 2, 10], 30_002), None);
        tagged(&registry, "call-a", "tag-a", &[1]);
        let generation = registry.call_binding("tag-a").expect("bound");
        tagged(&registry, "call-a", "tag-a", &[2]);
        assert_eq!(registry.call_binding("tag-a"), Some(generation));
        assert!(!registry.is_call_media_endpoint(
            "tag-a",
            generation,
            SocketAddr::from(([192, 0, 2, 10], 30_000))
        ));
        assert!(registry.is_call_media_endpoint(
            "tag-a",
            generation,
            SocketAddr::from(([192, 0, 2, 10], 30_002))
        ));
    }

    #[test]
    fn releasing_an_endpoint_empties_the_call_but_keeps_the_tag_bound() {
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [192, 0, 2, 10], 30_000);
        registry.register(media, None);
        tagged(&registry, "call-a", "tag-a", &[1]);
        let generation = registry.call_binding("tag-a").expect("bound");
        registry.release(media.id);
        assert_eq!(registry.call_binding("tag-a"), Some(generation));
        assert!(!registry.call_hosts_media_on("tag-a", generation, media.local_addr.ip()));
        assert!(!registry.is_call_media_endpoint("tag-a", generation, media.local_addr));
        // A port the OS hands to another call next is not this call's.
        registry.register(endpoint(9, [192, 0, 2, 10], 30_000), None);
        assert!(registry.is_live_media_endpoint(media.local_addr));
        assert!(!registry.is_call_media_endpoint("tag-a", generation, media.local_addr));
        registry.unbind_call("call-a", None, 0);
        assert_eq!(registry.tag_count(), 0);
        assert_eq!(registry.call_binding("tag-a"), None);
    }

    #[test]
    fn a_retired_tag_is_not_handed_to_another_call_inside_the_window() {
        let registry = MediaEndpointRegistry::new();
        registry.set_tag_retention_ticks(100);
        registry.register(endpoint(1, [192, 0, 2, 10], 30_000), None);
        registry
            .bind_call("call-a", 1, "tag-a", &[EndpointId(1)], 10)
            .expect("bind");
        let first = registry.call_binding("tag-a").expect("bound");
        registry.unbind_call("call-a", Some(1), 20);
        assert_eq!(registry.call_binding("tag-a"), None, "nothing is live");
        assert_eq!(registry.tag_holder("tag-a", 50).as_deref(), Some("call-a"));
        assert_eq!(registry.retired_tag_count(), 1);
        // Another call-id is refused for the whole window, and so is a fresh allocation's reach.
        for now in [20, 21, 119] {
            assert_eq!(
                registry.bind_call("call-c", 1, "tag-a", &[EndpointId(1)], now),
                Err(CallBindError::InUse),
                "tick {now}"
            );
        }
        assert_eq!(registry.call_binding("tag-a"), None);
        // After the window the tag is forgotten, and a claim is a new generation.
        registry.prune_tags(120);
        assert_eq!(registry.retired_tag_count(), 0);
        assert_eq!(registry.tag_holder("tag-a", 120), None);
        registry
            .bind_call("call-c", 1, "tag-a", &[EndpointId(1)], 120)
            .expect("free again");
        let second = registry.call_binding("tag-a").expect("bound");
        assert_ne!(first, second);
        assert!(!registry.is_call_media_endpoint(
            "tag-a",
            first,
            SocketAddr::from(([192, 0, 2, 10], 30_000))
        ));
    }

    #[test]
    fn the_window_is_read_from_the_clock_even_before_a_prune_runs() {
        let registry = MediaEndpointRegistry::new();
        registry.set_tag_retention_ticks(10);
        registry
            .bind_call("call-a", 1, "tag-a", &[], 0)
            .expect("bind");
        registry.unbind_call("call-a", Some(1), 5);
        // Expired at tick 15: a claim at tick 15 prunes itself and goes through.
        assert_eq!(registry.tag_holder("tag-a", 14).as_deref(), Some("call-a"));
        assert_eq!(registry.tag_holder("tag-a", 15), None);
        registry
            .bind_call("call-c", 1, "tag-a", &[], 15)
            .expect("bind");
        assert_eq!(registry.retired_tag_count(), 0);
    }

    #[test]
    fn the_retirement_queue_drains_and_stays_bounded_by_the_window() {
        let registry = MediaEndpointRegistry::new();
        registry.set_tag_retention_ticks(10);
        for round in 0..1_000u64 {
            let tag = format!("tag-{round}");
            registry
                .bind_call("call", round, &tag, &[], round)
                .expect("bind");
            registry.unbind_call("call", Some(round), round);
            // At most the tags retired in the last 10 ticks are held.
            assert!(registry.retired_tag_count() <= 11, "round {round}");
        }
        registry.prune_tags(2_000);
        assert_eq!(registry.retired_tag_count(), 0);
    }

    #[test]
    fn the_same_call_id_may_take_its_retired_tag_back_as_a_new_generation() {
        let registry = MediaEndpointRegistry::new();
        registry
            .bind_call("call-a", 1, "tag-a", &[], 0)
            .expect("bind");
        let first = registry.call_binding("tag-a").expect("bound");
        registry.unbind_call("call-a", Some(1), 1);
        registry
            .bind_call("call-a", 2, "tag-a", &[], 2)
            .expect("replacement");
        assert_ne!(registry.call_binding("tag-a"), Some(first));
        assert_eq!(registry.retired_tag_count(), 0);
    }

    #[test]
    fn a_stale_creation_cannot_bind_over_a_later_one() {
        let registry = MediaEndpointRegistry::new();
        registry
            .bind_call("call-a", 2, "tag-a", &[], 0)
            .expect("bind");
        assert_eq!(
            registry.bind_call("call-a", 1, "tag-a", &[], 0),
            Err(CallBindError::Stale)
        );
    }

    /// Nothing about the tag is reachable or indexed any more.
    fn assert_nothing_left(registry: &MediaEndpointRegistry, tag: &str, address: SocketAddr) {
        assert_eq!(registry.call_binding(tag), None);
        assert!(!registry.is_call_media_endpoint(tag, 1, address));
        assert!(registry.tagged.is_empty(), "no live entry");
        assert!(registry.tag_of_call.is_empty(), "no call index");
        assert!(registry.endpoint_tag.is_empty(), "no endpoint index");
    }

    #[test]
    fn a_settle_and_a_teardown_in_either_order_leave_nothing_reachable() {
        let address = SocketAddr::from(([192, 0, 2, 10], 30_000));
        // Order 1: the bind lands, then the teardown (unbind, then the endpoint release).
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [192, 0, 2, 10], 30_000);
        registry.register(media, None);
        registry
            .bind_call("call-a", 7, "tag-a", &[media.id], 0)
            .expect("bind");
        registry.unbind_call("call-a", Some(7), 0);
        registry.release(media.id);
        assert_nothing_left(&registry, "tag-a", address);

        // Order 2: the teardown lands first and the settle that read the call earlier binds after
        // it (before and after the endpoint release), then its post-check unbinds its own creation.
        for released_before_bind in [false, true] {
            let registry = MediaEndpointRegistry::new();
            registry.register(media, None);
            registry
                .bind_call("call-a", 7, "tag-a", &[media.id], 0)
                .expect("bind");
            registry.unbind_call("call-a", Some(7), 0);
            if released_before_bind {
                registry.release(media.id);
            }
            registry
                .bind_call("call-a", 7, "tag-a", &[media.id], 0)
                .expect("late bind");
            if !released_before_bind {
                registry.release(media.id);
            }
            registry.unbind_call("call-a", Some(7), 0);
            assert_nothing_left(&registry, "tag-a", address);
        }
    }

    #[test]
    fn a_late_unbind_of_one_creation_leaves_the_next_creations_entry_whole() {
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [192, 0, 2, 10], 30_000);
        registry.register(media, None);
        registry
            .bind_call("call-a", 8, "tag-a", &[media.id], 0)
            .expect("bind");
        let generation = registry.call_binding("tag-a").expect("bound");
        registry.unbind_call("call-a", Some(7), 0);
        assert_eq!(registry.call_binding("tag-a"), Some(generation));
        assert!(registry.is_call_media_endpoint("tag-a", generation, media.local_addr));
        registry.release(media.id);
        assert!(!registry.is_call_media_endpoint("tag-a", generation, media.local_addr));
    }

    #[test]
    fn a_replacement_of_the_same_call_id_is_a_new_generation() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [192, 0, 2, 10], 30_000), None);
        registry
            .bind_call("call-a", 1, "tag-a", &[EndpointId(1)], 0)
            .expect("bind");
        let first = registry.call_binding("tag-a").expect("bound");
        registry
            .bind_call("call-a", 2, "tag-a", &[EndpointId(1)], 0)
            .expect("bind");
        assert_ne!(registry.call_binding("tag-a"), Some(first));
    }

    #[test]
    fn an_older_creations_teardown_leaves_the_replacements_tag() {
        let registry = MediaEndpointRegistry::new();
        registry
            .bind_call("call-a", 2, "tag-a", &[], 0)
            .expect("bind");
        registry.unbind_call("call-a", Some(1), 0);
        assert_eq!(registry.tag_holder("tag-a", 0).as_deref(), Some("call-a"));
        registry.unbind_call("call-a", Some(2), 0);
        assert_eq!(
            registry.tag_holder("tag-a", DEFAULT_TAG_RETENTION_TICKS),
            None,
            "free again once the window has passed"
        );
        assert_eq!(registry.call_tag("call-a"), None);
        // Idempotent, and an untagged call is ignored.
        registry.unbind_call("call-a", Some(2), 0);
        registry.unbind_call("never-tagged", None, 0);
    }

    #[test]
    fn a_wildcard_bound_tagged_endpoint_is_the_calls_on_its_advertised_address() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [0, 0, 0, 0], 30_000), Some(v4([192, 0, 2, 10])));
        tagged(&registry, "call-a", "tag-a", &[1]);
        let generation = registry.call_binding("tag-a").expect("bound");
        assert!(registry.is_call_media_endpoint(
            "tag-a",
            generation,
            SocketAddr::from(([192, 0, 2, 10], 30_000))
        ));
        let mapped: SocketAddr = "[::ffff:192.0.2.10]:30000".parse().unwrap();
        assert!(registry.is_call_media_endpoint("tag-a", generation, mapped));
        assert!(registry.call_hosts_media_on("tag-a", generation, mapped.ip()));
    }

    #[test]
    fn tagging_an_endpoint_the_registry_never_entered_binds_an_empty_call() {
        let registry = MediaEndpointRegistry::new();
        registry
            .bind_call("call-a", 1, "tag-a", &[EndpointId(404)], 0)
            .expect("bind");
        let generation = registry.call_binding("tag-a").expect("bound");
        assert!(!registry.call_hosts_media_on("tag-a", generation, v4([192, 0, 2, 10])));
        assert!(
            registry.endpoint_tag.is_empty(),
            "an endpoint that was never entered leaves no index entry behind"
        );
    }

    #[test]
    fn concurrent_bind_release_and_unbind_drain_to_empty() {
        let registry = std::sync::Arc::new(MediaEndpointRegistry::new());
        let threads: Vec<_> = (0..8u64)
            .map(|thread| {
                let registry = registry.clone();
                std::thread::spawn(move || {
                    for round in 0..300u64 {
                        let id = thread * 1_000 + round;
                        let media = Endpoint {
                            id: EndpointId(id),
                            local_addr: SocketAddr::from((
                                [192, 0, 2, 10],
                                20_000 + (id % 9_000) as u16,
                            )),
                        };
                        registry.register(media, None);
                        let call = format!("call-{thread}");
                        let tag = format!("tag-{thread}");
                        let _ = registry.bind_call(&call, round, &tag, &[media.id], 0);
                        registry.release(media.id);
                        registry.unbind_call(&call, None, 0);
                    }
                })
            })
            .collect();
        for handle in threads {
            handle.join().expect("thread");
        }
        assert!(registry.is_empty());
        assert_eq!(registry.tag_count(), 0);
        assert!(registry.tag_of_call.is_empty());
        assert!(registry.endpoint_tag.is_empty());
    }

    #[test]
    fn concurrent_register_and_release_drain_to_empty() {
        let registry = std::sync::Arc::new(MediaEndpointRegistry::new());
        let threads: Vec<_> = (0..8u64)
            .map(|thread| {
                let registry = registry.clone();
                std::thread::spawn(move || {
                    for round in 0..500u64 {
                        let id = thread * 1_000 + round;
                        let media = Endpoint {
                            id: EndpointId(id),
                            local_addr: SocketAddr::from((
                                [192, 0, 2, 10],
                                20_000 + (id % 9_000) as u16,
                            )),
                        };
                        registry.register(media, None);
                        registry.release(media.id);
                    }
                })
            })
            .collect();
        for handle in threads {
            handle.join().expect("thread");
        }
        // Ports collide across threads (same address, different ids), so the address set may have
        // lost an entry another id still held; what must hold is that nothing is left once every id
        // has been released.
        assert!(registry.is_empty());
        assert!(!registry.hosts_media_on(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    }
}
