//! Multicast LAN peer discovery implementing [`PeerLocator`] using
//! Ed25519-signed [`LanBeacon`] datagrams.
//!
//! Discovered addresses are strictly untrusted candidate hints until they pass
//! [`hodion_core::EndpointFilterPolicy`] and mutual TLS 1.3 authentication.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hodion_core::{
    CandidateEndpoint, DEFAULT_LAN_DISCOVERY_PORT, DEFAULT_LAN_MULTICAST_ADDR, EndpointSource,
    Keypair, LAN_BEACON_LEN, LanBeacon, PeerId, ReplayCache, ReplayVerdict,
};
use hodion_net::bind_lan_multicast_socket;
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;

use crate::error::HodionError;
use crate::locator::PeerLocator;

const MIN_ANNOUNCE_INTERVAL: Duration = Duration::from_millis(20);
const RECV_BUF_LEN: usize = 512;

/// Configuration for [`LanPeerLocator`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct LanDiscoveryConfig {
    /// IPv4 link-local multicast group address.
    pub multicast_addr: Ipv4Addr,
    /// Shared UDP multicast discovery port.
    pub port: u16,
    /// Local IPv4 interface address used to join/send multicast packets.
    pub interface: Ipv4Addr,
    /// Whether locally sent multicast datagrams loop back to the same host.
    pub multicast_loopback: bool,
    /// Interval between signed beacon announcements.
    pub announce_interval: Duration,
    /// Duration after which an unrefreshed peer entry expires.
    pub peer_ttl: Duration,
    /// Maximum accepted age (seconds) for incoming beacon timestamps.
    pub max_age_secs: u64,
    /// Maximum accepted clock skew into the future (seconds).
    pub max_future_skew_secs: u64,
    /// Upper bound on cached peers to prevent memory exhaustion.
    pub max_peers: usize,
    /// Maximum `(peer, nonce)` pairs retained to reject replayed beacons.
    /// When full of live entries, further beacons are ignored (fail closed).
    pub replay_cache_entries: usize,
}

impl Default for LanDiscoveryConfig {
    fn default() -> Self {
        Self {
            multicast_addr: DEFAULT_LAN_MULTICAST_ADDR,
            port: DEFAULT_LAN_DISCOVERY_PORT,
            interface: Ipv4Addr::UNSPECIFIED,
            multicast_loopback: false,
            announce_interval: Duration::from_secs(2),
            peer_ttl: Duration::from_secs(15),
            max_age_secs: 120,
            max_future_skew_secs: 30,
            max_peers: 256,
            replay_cache_entries: 16_384,
        }
    }
}

#[derive(Debug)]
struct DiscoveredEntry {
    addr: SocketAddr,
    last_seen: Instant,
}

#[derive(Debug)]
struct LanLocatorInner {
    local_peer_id: PeerId,
    peer_ttl: Duration,
    max_peers: usize,
    peers: RwLock<BTreeMap<PeerId, DiscoveredEntry>>,
    task_abort: Mutex<Option<AbortHandle>>,
}

impl Drop for LanLocatorInner {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.task_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
    }
}

/// Active multicast LAN peer announcer and resolver implementing
/// [`PeerLocator`].
///
/// Cloning is cheap (reference-counted). When the last handle drops (or
/// [`Self::stop`] is called), the background multicast task aborts cleanly.
#[derive(Debug, Clone)]
pub struct LanPeerLocator {
    inner: Arc<LanLocatorInner>,
}

impl LanPeerLocator {
    /// Joins the configured IPv4 multicast group, begins announcing signed
    /// beacons for `quic_listen_port`, and caches verified remote peers.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Net`] if multicast socket setup fails, or
    /// [`HodionError::LanBeacon`] if `quic_listen_port == 0`.
    pub fn start(
        identity: Keypair,
        quic_listen_port: u16,
        config: LanDiscoveryConfig,
    ) -> Result<Self, HodionError> {
        // Validate port and randomness eagerly before spawning background task.
        let initial_beacon =
            LanBeacon::encode_signed(&identity, quic_listen_port, unix_now_secs())?;
        let std_socket = bind_lan_multicast_socket(
            config.multicast_addr,
            config.port,
            config.interface,
            config.multicast_loopback,
        )?;
        let socket = UdpSocket::from_std(std_socket).map_err(hodion_net::NetError::Multicast)?;
        let dest = SocketAddr::V4(SocketAddrV4::new(config.multicast_addr, config.port));

        let inner = Arc::new(LanLocatorInner {
            local_peer_id: identity.peer_id(),
            peer_ttl: config.peer_ttl,
            max_peers: config.max_peers.max(1),
            peers: RwLock::new(BTreeMap::new()),
            task_abort: Mutex::new(None),
        });

        let weak = Arc::downgrade(&inner);
        let task = tokio::spawn(async move {
            let _ = socket.send_to(&initial_beacon, dest).await;
            run_lan_loop(weak, socket, identity, quic_listen_port, dest, config).await;
        });

        if let Ok(mut guard) = inner.task_abort.lock() {
            *guard = Some(task.abort_handle());
        }

        tracing::info!(
            peer_id = %inner.local_peer_id.short_hex(),
            group = %config.multicast_addr,
            port = config.port,
            quic_listen_port,
            "LAN peer locator started"
        );

        Ok(Self { inner })
    }

    /// Returns all currently cached non-expired `(PeerId, SocketAddr)` pairs.
    #[must_use]
    pub fn discovered_peers(&self) -> Vec<(PeerId, SocketAddr)> {
        let now = Instant::now();
        self.inner.peers.read().map_or_else(
            |_| Vec::new(),
            |guard| {
                guard
                    .iter()
                    .filter(|(_, entry)| {
                        now.saturating_duration_since(entry.last_seen) <= self.inner.peer_ttl
                    })
                    .map(|(&peer_id, entry)| (peer_id, entry.addr))
                    .collect()
            },
        )
    }

    /// Stops the background multicast discovery task immediately.
    pub fn stop(&self) {
        if let Ok(mut guard) = self.inner.task_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
    }
}

impl PeerLocator for LanPeerLocator {
    fn resolve<'a>(
        &'a self,
        peer_id: &'a PeerId,
    ) -> Pin<Box<dyn Future<Output = Vec<CandidateEndpoint>> + Send + 'a>> {
        let now = Instant::now();
        let out = self
            .inner
            .peers
            .read()
            .ok()
            .and_then(|guard| guard.get(peer_id).map(|e| (e.addr, e.last_seen)))
            .filter(|(_, last_seen)| {
                now.saturating_duration_since(*last_seen) <= self.inner.peer_ttl
            })
            .map_or_else(Vec::new, |(addr, _)| {
                vec![CandidateEndpoint::new(addr, EndpointSource::LocalDiscovery)]
            });
        Box::pin(async move { out })
    }
}

async fn run_lan_loop(
    weak: Weak<LanLocatorInner>,
    socket: UdpSocket,
    identity: Keypair,
    quic_listen_port: u16,
    dest: SocketAddr,
    config: LanDiscoveryConfig,
) {
    let mut ticker = tokio::time::interval(config.announce_interval.max(MIN_ANNOUNCE_INTERVAL));
    ticker.tick().await;
    let mut buf = [0_u8; RECV_BUF_LEN];
    let mut replay = ReplayCache::new(
        config
            .max_age_secs
            .saturating_add(config.max_future_skew_secs),
        config.replay_cache_entries,
    );

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                prune_expired(&inner, Instant::now());
                if let Ok(beacon) = LanBeacon::encode_signed(&identity, quic_listen_port, unix_now_secs()) {
                    let _ = socket.send_to(&beacon, dest).await;
                }
            }
            recv_res = socket.recv_from(&mut buf) => {
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                let Ok((len, src)) = recv_res else {
                    continue;
                };
                if len != LAN_BEACON_LEN {
                    continue;
                }
                match LanBeacon::decode_and_verify(
                    &buf[..len],
                    unix_now_secs(),
                    config.max_age_secs,
                    config.max_future_skew_secs,
                ) {
                    Ok(beacon) if beacon.peer_id != inner.local_peer_id => {
                        if replay.check_and_insert(beacon.peer_id, beacon.nonce, unix_now_secs())
                            != ReplayVerdict::Fresh
                        {
                            tracing::debug!(%src, "ignored replayed LAN discovery beacon");
                            continue;
                        }
                        let candidate_addr = SocketAddr::new(src.ip(), beacon.port);
                        record_peer(&inner, beacon.peer_id, candidate_addr, Instant::now());
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::debug!(%src, error = %err, "ignored invalid LAN discovery beacon");
                    }
                }
            }
        }
    }
}

fn record_peer(inner: &LanLocatorInner, peer_id: PeerId, addr: SocketAddr, now: Instant) {
    let Ok(mut guard) = inner.peers.write() else {
        return;
    };
    guard.retain(|_, entry| now.saturating_duration_since(entry.last_seen) <= inner.peer_ttl);
    if !guard.contains_key(&peer_id) && guard.len() >= inner.max_peers {
        return;
    }
    let is_new = !guard.contains_key(&peer_id);
    guard.insert(
        peer_id,
        DiscoveredEntry {
            addr,
            last_seen: now,
        },
    );
    if is_new {
        tracing::info!(peer_id = %peer_id.short_hex(), %addr, "discovered LAN peer");
    }
}

fn prune_expired(inner: &LanLocatorInner, now: Instant) {
    if let Ok(mut guard) = inner.peers.write() {
        guard.retain(|_, entry| now.saturating_duration_since(entry.last_seen) <= inner.peer_ttl);
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
