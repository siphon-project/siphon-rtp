//! A TURN allocation bound to one call (RFC 8656 §21, docs/security-and-nat.md §11).
//!
//! Under the default `own-media` peer policy a valid credential reaches every live media endpoint
//! of the node, and a browser holds its credential by construction, so a credential handed out for
//! call A could relay into call B. A controller names the call (`turn_tag` on the control verb) and
//! mints the credential `<unix-expiry>:tag.<turn_tag>`. The HMAC covers the whole username, so the
//! id cannot be forged.
//!
//! A `tag.` id is recognisable from the username alone, so the binding is decided **once, at
//! Allocate, without asking the host**: such an allocation is call-bound for life, even when it
//! allocates before the call exists (a browser gathers before it offers). Which call it reaches is
//! resolved at every CreatePermission, ChannelBind and relayed packet: a tag nobody has registered is
//! the empty set, a registered one is that call's live endpoints
//! ([`call_hosts_media_on`](crate::OwnMediaEndpoints::call_hosts_media_on) and
//! [`is_call_media_endpoint`](crate::OwnMediaEndpoints::is_call_media_endpoint)), and an ended call
//! is the empty set again. It never falls back to the node-wide view. The first time the tag
//! resolves, its generation is pinned: a later claim of the tag by another call, or by a replacement
//! of the call-id, reaches nothing.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::{OwnMediaEndpoints, TurnConfig};

/// The prefix of a REST username id that binds the credential to the call named after it.
pub const CALL_ID_PREFIX: &str = "tag.";

/// The call an allocation is bound to: its tag, and the generation of the host's registration of it
/// once the tag has resolved. Owned by the allocation; the tag is stored once, at Allocate, so the
/// per-packet lookup is by `&str` and allocates nothing.
#[derive(Debug)]
pub struct CallBinding {
    tag: Box<str>,
    /// `0` until the tag first resolves to a live call (generations start at 1), then that call's.
    pinned: AtomicU64,
}

impl CallBinding {
    /// A binding to the call that registers `tag`, not yet resolved.
    #[must_use]
    pub fn new(tag: &str) -> Self {
        Self {
            tag: Box::from(tag),
            pinned: AtomicU64::new(0),
        }
    }

    /// A binding already pinned to `generation` of `tag`.
    #[must_use]
    pub fn pinned_to(tag: &str, generation: u64) -> Self {
        let binding = Self::new(tag);
        binding.pinned.store(generation, Ordering::Relaxed);
        binding
    }

    /// The call's tag.
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// The generation the allocation is pinned to, `None` while the tag has never resolved.
    #[must_use]
    pub fn generation(&self) -> Option<u64> {
        match self.pinned.load(Ordering::Relaxed) {
            0 => None,
            generation => Some(generation),
        }
    }

    /// The generation to judge a peer against: the pinned one, or, the first time the host has the
    /// tag registered, that one, which is then pinned. `None` while the tag is unregistered.
    pub(crate) fn resolve(&self, host: &dyn OwnMediaEndpoints) -> Option<u64> {
        if let Some(generation) = self.generation() {
            return Some(generation);
        }
        let current = host.call_binding(&self.tag)?;
        Some(
            match self
                .pinned
                .compare_exchange(0, current, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => current,
                Err(pinned) => pinned,
            },
        )
    }

    /// Whether the call has a live endpoint on `ip` (CreatePermission, ChannelBind).
    pub(crate) fn hosts_media_on(
        &self,
        host: &dyn OwnMediaEndpoints,
        ip: std::net::IpAddr,
    ) -> bool {
        self.resolve(host)
            .is_some_and(|generation| host.call_hosts_media_on(&self.tag, generation, ip))
    }

    /// Whether `endpoint` is a live endpoint of the call right now (every relayed packet).
    pub(crate) fn is_live_endpoint(
        &self,
        host: &dyn OwnMediaEndpoints,
        endpoint: std::net::SocketAddr,
    ) -> bool {
        self.resolve(host)
            .is_some_and(|generation| host.is_call_media_endpoint(&self.tag, generation, endpoint))
    }
}

/// The tag a coturn REST username `<unix-expiry>:tag.<tag>` binds to, `None` for any other username
/// (no id, another id, an empty tag): the node-wide compatibility path.
pub(crate) fn rest_username_tag(username: &str) -> Option<&str> {
    username
        .split_once(':')
        .and_then(|(_, id)| id.strip_prefix(CALL_ID_PREFIX))
        .filter(|tag| !tag.is_empty())
}

impl TurnConfig {
    /// The call `username` is bound to, decided from the username alone.
    pub(crate) fn call_binding_for(&self, username: &str) -> Option<CallBinding> {
        rest_username_tag(username).map(CallBinding::new)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use super::*;

    #[test]
    fn only_the_tag_prefix_binds() {
        assert_eq!(rest_username_tag("2000000000:tag.call-1"), Some("call-1"));
        assert_eq!(rest_username_tag("2000000000:tag.a.b"), Some("a.b"));
        for node_wide in [
            "2000000000",
            "2000000000:",
            "2000000000:call-1",
            "2000000000:tag.",
            "2000000000:Tag.call-1",
            "2000000000:x:tag.call-1",
            "",
        ] {
            assert_eq!(rest_username_tag(node_wide), None, "{node_wide}");
        }
    }

    #[test]
    fn the_binding_is_decided_without_the_host() {
        let config = TurnConfig::new("realm", b"secret".to_vec());
        let binding = config
            .call_binding_for("2000000000:tag.call-1")
            .expect("bound");
        assert_eq!(binding.tag(), "call-1");
        assert_eq!(binding.generation(), None);
        assert!(config.call_binding_for("2000000000:call-1").is_none());
    }

    struct Host(std::sync::Mutex<Option<u64>>);

    impl OwnMediaEndpoints for Host {
        fn hosts_media_on(&self, _ip: IpAddr) -> bool {
            true
        }
        fn is_live_media_endpoint(&self, _endpoint: SocketAddr) -> bool {
            true
        }
        fn call_binding(&self, tag: &str) -> Option<u64> {
            (tag == "call-1")
                .then(|| *self.0.lock().expect("lock"))
                .flatten()
        }
        fn call_hosts_media_on(&self, tag: &str, generation: u64, _ip: IpAddr) -> bool {
            tag == "call-1" && Some(generation) == *self.0.lock().expect("lock")
        }
        fn is_call_media_endpoint(&self, tag: &str, generation: u64, _e: SocketAddr) -> bool {
            tag == "call-1" && Some(generation) == *self.0.lock().expect("lock")
        }
    }

    #[test]
    fn an_unregistered_tag_reaches_nothing_then_pins_the_first_generation() {
        let host = Host(std::sync::Mutex::new(None));
        let binding = CallBinding::new("call-1");
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        let endpoint: SocketAddr = "192.0.2.1:4000".parse().expect("addr");
        assert!(!binding.hosts_media_on(&host, ip));
        assert!(!binding.is_live_endpoint(&host, endpoint));
        assert_eq!(binding.generation(), None);

        *host.0.lock().expect("lock") = Some(5);
        assert!(binding.hosts_media_on(&host, ip));
        assert_eq!(binding.generation(), Some(5));

        // The call is released and another claims the tag: the pinned generation reaches nothing.
        *host.0.lock().expect("lock") = Some(6);
        assert!(!binding.is_live_endpoint(&host, endpoint));
        *host.0.lock().expect("lock") = None;
        assert!(!binding.is_live_endpoint(&host, endpoint));
        assert_eq!(binding.generation(), Some(5));
    }

    #[test]
    fn a_host_that_does_not_know_calls_never_binds() {
        struct Plain;
        impl OwnMediaEndpoints for Plain {
            fn hosts_media_on(&self, _ip: IpAddr) -> bool {
                true
            }
            fn is_live_media_endpoint(&self, _endpoint: SocketAddr) -> bool {
                true
            }
        }
        let plain: &dyn OwnMediaEndpoints = &Plain;
        assert_eq!(plain.call_binding("call-1"), None);
        assert!(!plain.call_hosts_media_on("call-1", 1, "192.0.2.1".parse().expect("ip")));
        assert!(!plain.is_call_media_endpoint(
            "call-1",
            1,
            "192.0.2.1:4000".parse().expect("addr")
        ));
        let binding = CallBinding::new("call-1");
        assert!(!binding.is_live_endpoint(plain, "192.0.2.1:4000".parse().expect("addr")));
    }
}
