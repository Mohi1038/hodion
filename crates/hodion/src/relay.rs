//! Authenticated opaque UDP relay server and client for symmetric NAT
//! fallback.
//!
//! Because HODION enforces mutual TLS 1.3 authentication with pinned Ed25519
//! keys end-to-end inside QUIC, the relay only forwards opaque encrypted
//! datagrams and **cannot** read payloads or impersonate peers.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hodion_core::{
    Keypair, MAX_RELAY_PAYLOAD, PeerId, RELAY_FORWARD_HEADER_LEN, RelayFrame, ReplayCache,
    ReplayVerdict, decode_relay_frame, encode_relay_ack, encode_relay_forward,
    encode_relay_register,
};
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;

use crate::error::HodionError;

const RELAY_RECV_BUF_LEN: usize = RELAY_FORWARD_HEADER_LEN + MAX_RELAY_PAYLOAD + 128;
const REGISTER_MAX_ATTEMPTS: usize = 3;

/// Configuration bounds for [`RelayServer`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RelayServerConfig {
    /// Maximum concurrently registered peers retained in memory.
    pub max_peers: usize,
    /// Duration before an unrefreshed peer registration expires.
    pub peer_ttl: Duration,
    /// Maximum accepted age (seconds) for signed `Register` timestamps.
    pub max_age_secs: u64,
    /// Maximum accepted future clock skew (seconds).
    pub max_future_skew_secs: u64,
    /// Maximum forwarded packets permitted per source peer per 1-second window.
    pub max_packets_per_sec_per_peer: u32,
    /// Maximum `(peer, nonce)` pairs retained to reject replayed `Register`
    /// frames. When full of live entries, new registrations are refused
    /// (fail closed) rather than evicting a replay-protection entry.
    pub replay_cache_entries: usize,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            max_peers: 1024,
            peer_ttl: Duration::from_secs(60),
            max_age_secs: 120,
            max_future_skew_secs: 30,
            max_packets_per_sec_per_peer: 2_000,
            replay_cache_entries: 65_536,
        }
    }
}

/// Snapshot of [`RelayServer`] counters.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub struct RelayServerStats {
    /// Number of currently registered peer entries.
    pub registered_peers: usize,
    /// Total opaque datagrams forwarded between registered peers.
    pub forwarded_packets: u64,
    /// Total datagrams rejected (malformed, unauthenticated, spoofed, rate-limited, or unknown dst).
    pub dropped_packets: u64,
    /// Subset of drops caused by a replayed or replay-cache-refused `Register`.
    pub replay_rejected: u64,
}

struct PeerSlot {
    addr: SocketAddr,
    last_seen: Instant,
    window_start: Instant,
    window_packets: u32,
}

/// Lightweight authenticated opaque UDP relay server.
///
/// The background forwarding task aborts automatically on [`Self::stop`] or
/// when the last handle drops.
#[derive(Debug, Clone)]
pub struct RelayServer {
    local_addr: SocketAddr,
    registered_peers: Arc<AtomicU64>,
    forwarded_packets: Arc<AtomicU64>,
    dropped_packets: Arc<AtomicU64>,
    replay_rejected: Arc<AtomicU64>,
    task_abort: Arc<Mutex<Option<AbortHandle>>>,
}

impl RelayServer {
    /// Binds and starts a relay server on `bind_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Net`] if binding the UDP socket fails.
    pub async fn start(
        bind_addr: SocketAddr,
        config: RelayServerConfig,
    ) -> Result<Self, HodionError> {
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(hodion_net::NetError::Discovery)?;
        let local_addr = socket
            .local_addr()
            .map_err(hodion_net::NetError::Discovery)?;

        let registered_peers = Arc::new(AtomicU64::new(0));
        let forwarded_packets = Arc::new(AtomicU64::new(0));
        let dropped_packets = Arc::new(AtomicU64::new(0));
        let replay_rejected = Arc::new(AtomicU64::new(0));

        let reg_count = Arc::clone(&registered_peers);
        let fwd_count = Arc::clone(&forwarded_packets);
        let drop_count = Arc::clone(&dropped_packets);
        let replay_count = Arc::clone(&replay_rejected);

        let task = tokio::spawn(async move {
            run_relay_server(
                socket,
                config,
                reg_count,
                fwd_count,
                drop_count,
                replay_count,
            )
            .await;
        });

        tracing::info!(%local_addr, max_peers = config.max_peers, "HODION UDP relay server started");
        Ok(Self {
            local_addr,
            registered_peers,
            forwarded_packets,
            dropped_packets,
            replay_rejected,
            task_abort: Arc::new(Mutex::new(Some(task.abort_handle()))),
        })
    }

    /// Returns the UDP address peers register against.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns current relay forwarding and drop counters.
    #[must_use]
    pub fn stats(&self) -> RelayServerStats {
        let registered =
            usize::try_from(self.registered_peers.load(Ordering::Relaxed)).unwrap_or(usize::MAX);
        RelayServerStats {
            registered_peers: registered,
            forwarded_packets: self.forwarded_packets.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            replay_rejected: self.replay_rejected.load(Ordering::Relaxed),
        }
    }

    /// Stops the relay server task immediately.
    pub fn stop(&self) {
        if let Ok(mut guard) = self.task_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        if Arc::strong_count(&self.task_abort) == 1 {
            self.stop();
        }
    }
}

async fn run_relay_server(
    socket: UdpSocket,
    config: RelayServerConfig,
    reg_count: Arc<AtomicU64>,
    fwd_count: Arc<AtomicU64>,
    drop_count: Arc<AtomicU64>,
    replay_count: Arc<AtomicU64>,
) {
    let mut peers: BTreeMap<PeerId, PeerSlot> = BTreeMap::new();
    // Retain each accepted nonce for as long as its frame could still pass the
    // timestamp freshness check (`max_age + max_future_skew`).
    let mut replay = ReplayCache::new(
        config
            .max_age_secs
            .saturating_add(config.max_future_skew_secs),
        config.replay_cache_entries,
    );
    let mut buf = vec![0_u8; RELAY_RECV_BUF_LEN];

    while let Ok((len, src_addr)) = socket.recv_from(&mut buf).await {
        let now = Instant::now();
        peers.retain(|_, slot| now.saturating_duration_since(slot.last_seen) <= config.peer_ttl);
        reg_count.store(peers.len() as u64, Ordering::Relaxed);

        let Ok(frame) = decode_relay_frame(
            &buf[..len],
            unix_now_secs(),
            config.max_age_secs,
            config.max_future_skew_secs,
        ) else {
            drop_count.fetch_add(1, Ordering::Relaxed);
            continue;
        };

        match frame {
            RelayFrame::Register { peer_id, nonce, .. } => {
                if replay.check_and_insert(peer_id, nonce, unix_now_secs()) != ReplayVerdict::Fresh
                {
                    tracing::debug!(
                        peer_id = %peer_id.short_hex(),
                        %src_addr,
                        "rejected replayed or replay-cache-refused relay registration"
                    );
                    replay_count.fetch_add(1, Ordering::Relaxed);
                    drop_count.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if !peers.contains_key(&peer_id) && peers.len() >= config.max_peers.max(1) {
                    drop_count.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                peers.insert(
                    peer_id,
                    PeerSlot {
                        addr: src_addr,
                        last_seen: now,
                        window_start: now,
                        window_packets: 0,
                    },
                );
                reg_count.store(peers.len() as u64, Ordering::Relaxed);
                let ack = encode_relay_ack(nonce);
                let _ = socket.send_to(&ack, src_addr).await;
            }
            RelayFrame::RegisteredAck { .. } => {
                drop_count.fetch_add(1, Ordering::Relaxed);
            }
            RelayFrame::Forward { dst, src, .. } => {
                let dst_addr = {
                    let Some(src_slot) = peers.get_mut(&src) else {
                        drop_count.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if src_slot.addr != src_addr {
                        drop_count.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if now.saturating_duration_since(src_slot.window_start)
                        >= Duration::from_secs(1)
                    {
                        src_slot.window_start = now;
                        src_slot.window_packets = 0;
                    }
                    if src_slot.window_packets >= config.max_packets_per_sec_per_peer {
                        drop_count.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    src_slot.window_packets = src_slot.window_packets.saturating_add(1);
                    src_slot.last_seen = now;
                    peers.get(&dst).map(|slot| slot.addr)
                };

                if let Some(target) = dst_addr {
                    let _ = socket.send_to(&buf[..len], target).await;
                    fwd_count.fetch_add(1, Ordering::Relaxed);
                } else {
                    drop_count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

/// Configuration for [`RelayClient`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RelayClientConfig {
    /// Interval between signed registration refreshes.
    pub refresh_interval: Duration,
    /// Timeout per registration attempt awaiting `RegisteredAck`.
    pub register_timeout: Duration,
    /// Maximum concurrent per-peer loopback tunnel sockets.
    pub max_tunnels: usize,
    /// Duration after which an idle per-peer loopback tunnel socket and its
    /// forwarding task are closed and reclaimed.
    pub tunnel_idle_ttl: Duration,
}

impl Default for RelayClientConfig {
    fn default() -> Self {
        Self {
            refresh_interval: Duration::from_secs(15),
            register_timeout: Duration::from_secs(2),
            max_tunnels: 64,
            tunnel_idle_ttl: Duration::from_secs(120),
        }
    }
}

#[derive(Debug)]
struct TunnelEntry {
    local_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    last_active_ms: Arc<AtomicU64>,
    abort: AbortHandle,
}

#[derive(Debug)]
struct RelayClientInner {
    local_peer_id: PeerId,
    local_quic_addr: SocketAddr,
    relay_addr: SocketAddr,
    relay_socket: Arc<UdpSocket>,
    max_tunnels: usize,
    tunnel_idle_ttl: Duration,
    started_at: Instant,
    tunnels: RwLock<BTreeMap<PeerId, TunnelEntry>>,
    task_abort: Mutex<Option<AbortHandle>>,
}

impl Drop for RelayClientInner {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.task_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
        if let Ok(mut tunnels) = self.tunnels.write() {
            for (_, entry) in std::mem::take(&mut *tunnels) {
                entry.abort.abort();
            }
        }
    }
}

/// Authenticated client bridging a local QUIC endpoint (`Node` or
/// `MultipathNode`) with a [`RelayServer`] via per-peer loopback proxy sockets.
///
/// Pass [`Self::tunnel_addr_for`] into `connect`, `StaticPeerLocator`, or
/// `MultipathSession::add_path` to carry end-to-end-encrypted sessions over
/// the relay seamlessly.
#[derive(Debug, Clone)]
pub struct RelayClient {
    inner: Arc<RelayClientInner>,
}

impl RelayClient {
    /// Registers `identity` with `relay_addr` and starts bridging opaque QUIC
    /// packets to and from `local_quic_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Net`], [`HodionError::Relay`], or
    /// [`HodionError::NatTimeout`] if registration fails.
    pub async fn connect(
        identity: Keypair,
        local_quic_addr: SocketAddr,
        relay_addr: SocketAddr,
        config: RelayClientConfig,
    ) -> Result<Self, HodionError> {
        let bind_addr = bind_addr_for_target(relay_addr);
        let relay_socket = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .map_err(hodion_net::NetError::Discovery)?,
        );
        let normalized_quic = normalize_loopback(local_quic_addr);

        register_with_relay(
            &relay_socket,
            &identity,
            relay_addr,
            config.register_timeout,
        )
        .await?;

        let inner = Arc::new(RelayClientInner {
            local_peer_id: identity.peer_id(),
            local_quic_addr: normalized_quic,
            relay_addr,
            relay_socket,
            max_tunnels: config.max_tunnels.max(1),
            tunnel_idle_ttl: config.tunnel_idle_ttl,
            started_at: Instant::now(),
            tunnels: RwLock::new(BTreeMap::new()),
            task_abort: Mutex::new(None),
        });

        let weak = Arc::downgrade(&inner);
        let task = tokio::spawn(async move {
            run_relay_client_loop(weak, identity, config.refresh_interval).await;
        });
        if let Ok(mut guard) = inner.task_abort.lock() {
            *guard = Some(task.abort_handle());
        }

        tracing::info!(
            peer_id = %inner.local_peer_id.short_hex(),
            %relay_addr,
            local_quic_addr = %normalized_quic,
            "connected to HODION UDP relay"
        );
        Ok(Self { inner })
    }

    /// Returns the loopback proxy address dedicated to reaching `remote_peer`
    /// through this relay (creating it if needed).
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Net`] if binding the loopback socket fails, or
    /// [`HodionError::NoReachableEndpoints`] if `max_tunnels` is exhausted.
    pub async fn tunnel_addr_for(&self, remote_peer: PeerId) -> Result<SocketAddr, HodionError> {
        get_or_create_tunnel(&self.inner, remote_peer).await
    }

    /// Removes and aborts the loopback tunnel for `remote_peer` immediately,
    /// returning `true` if one existed.
    #[must_use]
    pub fn remove_tunnel(&self, remote_peer: PeerId) -> bool {
        self.inner.tunnels.write().is_ok_and(|mut guard| {
            guard.remove(&remote_peer).is_some_and(|entry| {
                entry.abort.abort();
                true
            })
        })
    }

    /// Returns the number of currently open per-peer loopback tunnels.
    #[must_use]
    pub fn active_tunnels(&self) -> usize {
        self.inner.tunnels.read().map_or(0, |guard| guard.len())
    }

    /// Returns the address of the upstream [`RelayServer`].
    #[must_use]
    pub fn relay_addr(&self) -> SocketAddr {
        self.inner.relay_addr
    }

    /// Stops background relay refresh and all loopback tunnel tasks.
    pub fn stop(&self) {
        if let Ok(mut guard) = self.inner.task_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
        if let Ok(mut tunnels) = self.inner.tunnels.write() {
            for (_, entry) in std::mem::take(&mut *tunnels) {
                entry.abort.abort();
            }
        }
    }
}

async fn register_with_relay(
    relay_socket: &UdpSocket,
    identity: &Keypair,
    relay_addr: SocketAddr,
    timeout: Duration,
) -> Result<(), HodionError> {
    let mut buf = [0_u8; 64];
    for _ in 0..REGISTER_MAX_ATTEMPTS {
        let (packet, nonce) = encode_relay_register(identity, unix_now_secs())?;
        relay_socket
            .send_to(&packet, relay_addr)
            .await
            .map_err(hodion_net::NetError::Discovery)?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, relay_socket.recv_from(&mut buf)).await {
                Ok(Ok((len, src))) if src == relay_addr => {
                    if matches!(
                        decode_relay_frame(&buf[..len], unix_now_secs(), 120, 30),
                        Ok(RelayFrame::RegisteredAck { nonce: ack }) if ack == nonce
                    ) {
                        return Ok(());
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(err)) => return Err(hodion_net::NetError::Discovery(err).into()),
                Err(_) => break,
            }
        }
    }
    Err(HodionError::NatTimeout("relay registration"))
}

fn elapsed_ms(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn duration_ms(dur: Duration) -> u64 {
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn prune_idle_tunnels_locked(
    tunnels: &mut BTreeMap<PeerId, TunnelEntry>,
    now_ms: u64,
    ttl_ms: u64,
) {
    tunnels.retain(|peer, entry| {
        let last_ms = entry.last_active_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last_ms) >= ttl_ms {
            entry.abort.abort();
            tracing::debug!(peer_id = %peer.short_hex(), "evicted idle relay tunnel");
            false
        } else {
            true
        }
    });
}

async fn run_relay_client_loop(
    weak: Weak<RelayClientInner>,
    identity: Keypair,
    refresh_interval: Duration,
) {
    let mut ticker = tokio::time::interval(refresh_interval.max(Duration::from_millis(200)));
    ticker.tick().await;
    let mut buf = vec![0_u8; RELAY_RECV_BUF_LEN];

    let Some(relay_socket) = weak.upgrade().map(|i| Arc::clone(&i.relay_socket)) else {
        return;
    };

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                if let Ok(mut guard) = inner.tunnels.write() {
                    prune_idle_tunnels_locked(
                        &mut guard,
                        elapsed_ms(inner.started_at),
                        duration_ms(inner.tunnel_idle_ttl),
                    );
                }
                if let Ok((packet, _)) = encode_relay_register(&identity, unix_now_secs()) {
                    let _ = inner.relay_socket.send_to(&packet, inner.relay_addr).await;
                }
            }
            recv_res = relay_socket.recv_from(&mut buf) => {
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                let Ok((len, src_addr)) = recv_res else {
                    continue;
                };
                if src_addr != inner.relay_addr {
                    continue;
                }
                if let Ok(RelayFrame::Forward { dst, src, payload }) =
                    decode_relay_frame(&buf[..len], unix_now_secs(), 120, 30)
                    && dst == inner.local_peer_id
                    && let Ok(tunnel_sock) = ensure_tunnel_socket(&inner, src).await
                {
                    let _ = tunnel_sock.send_to(payload, inner.local_quic_addr).await;
                }
            }
        }
    }
}

async fn get_or_create_tunnel(
    inner: &Arc<RelayClientInner>,
    remote_peer: PeerId,
) -> Result<SocketAddr, HodionError> {
    let now_ms = elapsed_ms(inner.started_at);
    if let Ok(guard) = inner.tunnels.read()
        && let Some(entry) = guard.get(&remote_peer)
    {
        entry.last_active_ms.store(now_ms, Ordering::Relaxed);
        return Ok(entry.local_addr);
    }
    let _ = ensure_tunnel_socket(inner, remote_peer).await?;
    inner
        .tunnels
        .read()
        .ok()
        .and_then(|guard| guard.get(&remote_peer).map(|e| e.local_addr))
        .ok_or(HodionError::NoReachableEndpoints(remote_peer))
}

async fn ensure_tunnel_socket(
    inner: &Arc<RelayClientInner>,
    remote_peer: PeerId,
) -> Result<Arc<UdpSocket>, HodionError> {
    let now_ms = elapsed_ms(inner.started_at);
    if let Ok(guard) = inner.tunnels.read()
        && let Some(entry) = guard.get(&remote_peer)
    {
        entry.last_active_ms.store(now_ms, Ordering::Relaxed);
        return Ok(Arc::clone(&entry.socket));
    }

    // Reclaim idle tunnels before allocating a new loopback UDP socket when near capacity.
    if let Ok(mut guard) = inner.tunnels.write() {
        prune_idle_tunnels_locked(&mut guard, now_ms, duration_ms(inner.tunnel_idle_ttl));
        if guard.len() >= inner.max_tunnels {
            return Err(HodionError::NoReachableEndpoints(remote_peer));
        }
    }

    let loopback_bind = if inner.local_quic_addr.is_ipv4() {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    } else {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
    };
    let sock = Arc::new(
        UdpSocket::bind(loopback_bind)
            .await
            .map_err(hodion_net::NetError::Discovery)?,
    );
    let local_addr = sock.local_addr().map_err(hodion_net::NetError::Discovery)?;

    let mut guard = inner
        .tunnels
        .write()
        .map_err(|_| HodionError::NoReachableEndpoints(remote_peer))?;
    let insert_ms = elapsed_ms(inner.started_at);
    prune_idle_tunnels_locked(&mut guard, insert_ms, duration_ms(inner.tunnel_idle_ttl));
    if let Some(existing) = guard.get(&remote_peer) {
        existing.last_active_ms.store(insert_ms, Ordering::Relaxed);
        return Ok(Arc::clone(&existing.socket));
    }
    if guard.len() >= inner.max_tunnels {
        return Err(HodionError::NoReachableEndpoints(remote_peer));
    }

    let last_active_ms = Arc::new(AtomicU64::new(insert_ms));
    let task_active = Arc::clone(&last_active_ms);
    let started_at = inner.started_at;
    let task_sock = Arc::clone(&sock);
    let relay_socket = Arc::clone(&inner.relay_socket);
    let relay_addr = inner.relay_addr;
    let local_peer = inner.local_peer_id;
    let local_quic_addr = inner.local_quic_addr;
    let task = tokio::spawn(async move {
        let mut buf = vec![0_u8; MAX_RELAY_PAYLOAD + 64];
        while let Ok((len, src)) = task_sock.recv_from(&mut buf).await {
            if src != local_quic_addr {
                continue;
            }
            task_active.store(elapsed_ms(started_at), Ordering::Relaxed);
            if let Ok(frame) = encode_relay_forward(remote_peer, local_peer, &buf[..len]) {
                let _ = relay_socket.send_to(&frame, relay_addr).await;
            }
        }
    });

    guard.insert(
        remote_peer,
        TunnelEntry {
            local_addr,
            socket: Arc::clone(&sock),
            last_active_ms,
            abort: task.abort_handle(),
        },
    );
    Ok(sock)
}

const fn normalize_loopback(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, addr.port()))
        }
        IpAddr::V6(v6) if v6.is_unspecified() => {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, addr.port(), 0, 0))
        }
        _ => addr,
    }
}

const fn bind_addr_for_target(target: SocketAddr) -> SocketAddr {
    match target.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        }
        IpAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V6(v6) if v6.is_loopback() => {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
        }
        IpAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
