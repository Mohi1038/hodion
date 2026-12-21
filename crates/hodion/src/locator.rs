//! Pluggable asynchronous peer address resolution boundary.
//!
//! All addresses returned by a [`PeerLocator`] are treated as **untrusted
//! candidate hints**: they must pass [`hodion_core::EndpointFilterPolicy`] and
//! mutual cryptographic Ed25519 authentication inside TLS 1.3 before any
//! application traffic is exchanged.

use core::future::Future;
use core::pin::Pin;

use hodion_core::{CandidateEndpoint, PeerId, StaticPeerLocator};

/// Resolves a [`PeerId`] into untrusted candidate socket addresses.
pub trait PeerLocator: Send + Sync {
    /// Returns candidate remote endpoints where `peer_id` may be reachable.
    fn resolve<'a>(
        &'a self,
        peer_id: &'a PeerId,
    ) -> Pin<Box<dyn Future<Output = Vec<CandidateEndpoint>> + Send + 'a>>;
}

impl PeerLocator for StaticPeerLocator {
    fn resolve<'a>(
        &'a self,
        peer_id: &'a PeerId,
    ) -> Pin<Box<dyn Future<Output = Vec<CandidateEndpoint>> + Send + 'a>> {
        let candidates = StaticPeerLocator::resolve(self, peer_id);
        Box::pin(async move { candidates })
    }
}
