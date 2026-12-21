//! Untrusted candidate endpoint filtering and static peer locator types.
//!
//! Endpoint discovery hints are strictly untrusted input (see `THREAT_MODEL.md`).
//! [`EndpointFilterPolicy`] prevents invalid, multicast, unspecified, or
//! policy-disallowed ranges from being dialed, and caps candidate count per
//! peer to prevent resource exhaustion.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use crate::identity::PeerId;

/// Origin of a candidate peer endpoint hint.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum EndpointSource {
    /// Explicitly configured by the local operator or application.
    Static,
    /// Discovered via local-network mechanisms (e.g., mDNS/LAN).
    LocalDiscovery,
    /// Advertised by a remote peer (treated as untrusted hint until probed).
    PeerAdvertised,
}

/// Candidate socket address associated with a [`PeerId`].
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct CandidateEndpoint {
    /// Candidate remote IP and UDP port.
    pub addr: SocketAddr,
    /// Source that supplied this hint.
    pub source: EndpointSource,
}

impl CandidateEndpoint {
    /// Constructs a new candidate endpoint.
    #[must_use]
    pub const fn new(addr: SocketAddr, source: EndpointSource) -> Self {
        Self { addr, source }
    }
}

/// Policy filtering candidate peer addresses prior to dialing or probing.
///
/// Port `0`, unspecified addresses (`0.0.0.0`, `::`), and multicast addresses
/// are **always** rejected regardless of policy flags.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct EndpointFilterPolicy {
    /// Whether loopback addresses (`127.0.0.0/8`, `::1`) are permitted.
    pub allow_loopback: bool,
    /// Whether private/ULA addresses (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`)
    /// are permitted.
    pub allow_private: bool,
    /// Whether link-local addresses (`169.254.0.0/16`, `fe80::/10`) are permitted.
    pub allow_link_local: bool,
    /// Maximum deduplicated candidates returned for a single peer lookup.
    pub max_candidates_per_peer: usize,
}

impl EndpointFilterPolicy {
    /// Allows private LAN, link-local, and public addresses, but rejects loopback.
    #[must_use]
    pub const fn lan_and_direct() -> Self {
        Self {
            allow_loopback: false,
            allow_private: true,
            allow_link_local: true,
            max_candidates_per_peer: 16,
        }
    }

    /// Allows loopback, private, link-local, and public addresses (useful for
    /// local integration testing).
    #[must_use]
    pub const fn local_testing() -> Self {
        Self {
            allow_loopback: true,
            allow_private: true,
            allow_link_local: true,
            max_candidates_per_peer: 16,
        }
    }

    /// Allows only globally routable addresses, rejecting loopback, private,
    /// and link-local ranges.
    #[must_use]
    pub const fn public_only() -> Self {
        Self {
            allow_loopback: false,
            allow_private: false,
            allow_link_local: false,
            max_candidates_per_peer: 16,
        }
    }

    /// Returns `true` if `addr` is permitted under this policy.
    #[must_use]
    pub fn is_addr_allowed(&self, addr: SocketAddr) -> bool {
        if addr.port() == 0 {
            return false;
        }
        let ip = addr.ip();
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        if ip.is_loopback() && !self.allow_loopback {
            return false;
        }
        if is_link_local(ip) && !self.allow_link_local {
            return false;
        }
        if is_private_or_ula(ip) && !self.allow_private {
            return false;
        }
        true
    }

    /// Filters, deduplicates by [`SocketAddr`], and truncates `candidates` to
    /// `max_candidates_per_peer`, preserving original order.
    #[must_use]
    pub fn filter(&self, candidates: &[CandidateEndpoint]) -> Vec<CandidateEndpoint> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for &candidate in candidates {
            if out.len() >= self.max_candidates_per_peer {
                break;
            }
            if self.is_addr_allowed(candidate.addr) && seen.insert(candidate.addr) {
                out.push(candidate);
            }
        }
        out
    }
}

impl Default for EndpointFilterPolicy {
    fn default() -> Self {
        Self::lan_and_direct()
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_private_or_ula(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Simple in-memory locator mapping [`PeerId`] values to static candidate
/// endpoints.
#[derive(Debug, Clone, Default)]
pub struct StaticPeerLocator {
    entries: BTreeMap<PeerId, Vec<CandidateEndpoint>>,
}

impl StaticPeerLocator {
    /// Creates an empty static locator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Inserts a statically configured socket address for `peer_id`.
    pub fn insert(&mut self, peer_id: PeerId, addr: SocketAddr) {
        self.insert_candidate(
            peer_id,
            CandidateEndpoint::new(addr, EndpointSource::Static),
        );
    }

    /// Inserts a candidate endpoint with an explicit [`EndpointSource`].
    pub fn insert_candidate(&mut self, peer_id: PeerId, candidate: CandidateEndpoint) {
        self.entries.entry(peer_id).or_default().push(candidate);
    }

    /// Returns all registered candidate endpoints for `peer_id`.
    #[must_use]
    pub fn resolve(&self, peer_id: &PeerId) -> Vec<CandidateEndpoint> {
        self.entries.get(peer_id).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;

    fn addr(s: &str) -> SocketAddr {
        match SocketAddr::from_str(s) {
            Ok(a) => a,
            Err(err) => panic!("invalid addr {s}: {err}"),
        }
    }

    #[test]
    fn filter_rejects_invalid_and_disallowed_ranges() {
        let public = EndpointFilterPolicy::public_only();
        assert!(!public.is_addr_allowed(addr("127.0.0.1:4000")));
        assert!(!public.is_addr_allowed(addr("[::1]:4000")));
        assert!(!public.is_addr_allowed(addr("10.0.0.1:4000")));
        assert!(!public.is_addr_allowed(addr("192.168.1.1:4000")));
        assert!(!public.is_addr_allowed(addr("169.254.1.1:4000")));
        assert!(!public.is_addr_allowed(addr("[fe80::1]:4000")));
        assert!(!public.is_addr_allowed(addr("[fc00::1]:4000")));
        assert!(!public.is_addr_allowed(addr("0.0.0.0:4000")));
        assert!(!public.is_addr_allowed(addr("[::]:4000")));
        assert!(!public.is_addr_allowed(addr("224.0.0.1:4000")));
        assert!(!public.is_addr_allowed(addr("8.8.8.8:0")));
        assert!(public.is_addr_allowed(addr("8.8.8.8:4433")));

        let local = EndpointFilterPolicy::local_testing();
        assert!(local.is_addr_allowed(addr("127.0.0.1:4000")));
        assert!(local.is_addr_allowed(addr("192.168.1.1:4000")));
        assert!(!local.is_addr_allowed(addr("0.0.0.0:4000")));
        assert!(!local.is_addr_allowed(addr("127.0.0.1:0")));
    }

    #[test]
    fn filter_deduplicates_and_truncates() {
        let mut policy = EndpointFilterPolicy::local_testing();
        policy.max_candidates_per_peer = 2;

        let input = [
            CandidateEndpoint::new(addr("127.0.0.1:1000"), EndpointSource::Static),
            CandidateEndpoint::new(addr("127.0.0.1:1000"), EndpointSource::PeerAdvertised),
            CandidateEndpoint::new(addr("192.168.0.2:2000"), EndpointSource::LocalDiscovery),
            CandidateEndpoint::new(addr("10.0.0.3:3000"), EndpointSource::Static),
        ];

        let filtered = policy.filter(&input);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].addr, addr("127.0.0.1:1000"));
        assert_eq!(filtered[0].source, EndpointSource::Static);
        assert_eq!(filtered[1].addr, addr("192.168.0.2:2000"));
    }

    #[test]
    fn static_locator_resolves_registered_candidates() {
        let peer = PeerId::from_bytes([0x12_u8; 32]);
        let other = PeerId::from_bytes([0x34_u8; 32]);
        let mut locator = StaticPeerLocator::new();
        locator.insert(peer, addr("192.168.1.10:9000"));

        let found = locator.resolve(&peer);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].addr, addr("192.168.1.10:9000"));
        assert_eq!(found[0].source, EndpointSource::Static);
        assert_eq!(locator.resolve(&other), []);
    }
}
