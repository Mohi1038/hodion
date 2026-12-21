//! Deterministic UDP packet-impairment proxy for cross-platform testing.
//!
//! > **Important:** This module provides a **simulated** network impairment
//! > harness running over loopback UDP sockets. It enables fast, repeatable
//! > tests of latency, jitter, packet loss, and blackholes on any OS (including
//! > macOS), but it does **not** replace Linux `netns` + `tc netem` tests or
//! > physical multi-interface integration tests (see `ROADMAP.md`).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::AbortHandle;

use crate::error::TransportError;

const MAX_UDP_PAYLOAD: usize = 65_535;

/// Impairment profile applied to each forwarded UDP datagram per direction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkProfile {
    /// Baseline one-way delay added to each forwarded packet.
    pub base_latency: Duration,
    /// Symmetric jitter bound (`base_latency ± jitter`, clamped at zero).
    pub jitter: Duration,
    /// Probability in `[0.0, 1.0]` of dropping each packet.
    pub loss_rate: f64,
    /// If `true`, drops 100% of packets in both directions.
    pub blackhole: bool,
}

impl Default for LinkProfile {
    fn default() -> Self {
        Self {
            base_latency: Duration::ZERO,
            jitter: Duration::ZERO,
            loss_rate: 0.0,
            blackhole: false,
        }
    }
}

/// Counters recorded by an [`ImpairmentProxy`].
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub struct ProxyStats {
    /// Total datagrams scheduled for forwarding.
    pub forwarded_packets: u64,
    /// Total datagrams dropped due to loss rate or blackhole.
    pub dropped_packets: u64,
}

/// Loopback UDP forwarding proxy injecting deterministic latency, jitter,
/// loss, and blackhole behavior between a single client socket and a fixed
/// target address.
///
/// The background forwarding task is aborted automatically on drop.
#[derive(Debug)]
pub struct ImpairmentProxy {
    proxy_addr: SocketAddr,
    profile: Arc<RwLock<LinkProfile>>,
    forwarded: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    task_abort: AbortHandle,
}

impl Drop for ImpairmentProxy {
    fn drop(&mut self) {
        self.task_abort.abort();
    }
}

impl ImpairmentProxy {
    /// Starts a new impairment proxy on `127.0.0.1:0` forwarding to
    /// `target_addr` with deterministic PRNG `seed`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Bind`] if binding the loopback socket fails.
    pub async fn start(
        target_addr: SocketAddr,
        profile: LinkProfile,
        seed: u64,
    ) -> Result<Self, TransportError> {
        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let proxy_addr = socket.local_addr()?;

        let shared_profile = Arc::new(RwLock::new(profile));
        let forwarded = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));

        let task_socket = Arc::clone(&socket);
        let task_profile = Arc::clone(&shared_profile);
        let task_forwarded = Arc::clone(&forwarded);
        let task_dropped = Arc::clone(&dropped);

        let handle = tokio::spawn(async move {
            let mut rng = XorShift64::new(seed);
            let mut client_addr: Option<SocketAddr> = None;
            let mut buf = vec![0_u8; MAX_UDP_PAYLOAD];

            while let Ok((len, src)) = task_socket.recv_from(&mut buf).await {
                let dst = if src == target_addr {
                    let Some(client) = client_addr else {
                        continue;
                    };
                    client
                } else {
                    client_addr = Some(src);
                    target_addr
                };

                let current = task_profile.read().map(|guard| *guard).unwrap_or_default();

                if current.blackhole || rng.should_drop(current.loss_rate) {
                    task_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let delay = rng.sample_delay(current.base_latency, current.jitter);
                let payload = buf[..len].to_vec();
                task_forwarded.fetch_add(1, Ordering::Relaxed);

                if delay.is_zero() {
                    let _ = task_socket.send_to(&payload, dst).await;
                } else {
                    let sender = Arc::clone(&task_socket);
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = sender.send_to(&payload, dst).await;
                    });
                }
            }
        });

        Ok(Self {
            proxy_addr,
            profile: shared_profile,
            forwarded,
            dropped,
            task_abort: handle.abort_handle(),
        })
    }

    /// Returns the loopback address clients should dial instead of
    /// `target_addr`.
    #[must_use]
    pub const fn proxy_addr(&self) -> SocketAddr {
        self.proxy_addr
    }

    /// Replaces the active [`LinkProfile`] for subsequent datagrams.
    pub fn set_profile(&self, profile: LinkProfile) {
        if let Ok(mut guard) = self.profile.write() {
            *guard = profile;
        }
    }

    /// Toggles blackhole mode without modifying latency/jitter/loss settings.
    pub fn set_blackhole(&self, enabled: bool) {
        if let Ok(mut guard) = self.profile.write() {
            guard.blackhole = enabled;
        }
    }

    /// Returns current forwarded/dropped packet counters.
    #[must_use]
    pub fn stats(&self) -> ProxyStats {
        ProxyStats {
            forwarded_packets: self.forwarded.load(Ordering::Relaxed),
            dropped_packets: self.dropped.load(Ordering::Relaxed),
        }
    }
}

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        // Avoid the zero fixed point.
        if seed == 0 {
            Self(0x9e37_79b9_7f4a_7c15)
        } else {
            Self(seed)
        }
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[allow(clippy::cast_precision_loss)]
    fn next_unit_f64(&mut self) -> f64 {
        (self.next_u64() as f64) / (u64::MAX as f64)
    }

    fn should_drop(&mut self, loss_rate: f64) -> bool {
        if !loss_rate.is_finite() || loss_rate <= 0.0 {
            return false;
        }
        if loss_rate >= 1.0 {
            return true;
        }
        self.next_unit_f64() < loss_rate
    }

    fn sample_delay(&mut self, base: Duration, jitter: Duration) -> Duration {
        if jitter.is_zero() {
            return base;
        }
        let unit = self.next_unit_f64(); // [0.0, 1.0]
        let signed = (unit * 2.0) - 1.0; // [-1.0, 1.0]
        let delta_secs = (base.as_secs_f64() + signed * jitter.as_secs_f64()).max(0.0);
        Duration::from_secs_f64(delta_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xorshift_drop_and_delay_are_deterministic() {
        let mut r1 = XorShift64::new(42);
        let mut r2 = XorShift64::new(42);
        let drops1: Vec<bool> = (0..200).map(|_| r1.should_drop(0.25)).collect();
        let drops2: Vec<bool> = (0..200).map(|_| r2.should_drop(0.25)).collect();
        assert_eq!(drops1, drops2);

        let dropped = drops1.iter().filter(|&&d| d).count();
        assert!(
            (25..=75).contains(&dropped),
            "unexpected drop count: {dropped}"
        );

        assert!(!r1.should_drop(0.0));
        assert!(r1.should_drop(1.0));

        let d = r1.sample_delay(Duration::from_millis(20), Duration::from_millis(50));
        assert!(d <= Duration::from_millis(70));
    }

    #[tokio::test]
    async fn blackhole_drops_all_packets_and_cleanly_forwards_when_disabled() {
        let target = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => s,
            Err(err) => panic!("bind target: {err}"),
        };
        let target_addr = match target.local_addr() {
            Ok(a) => a,
            Err(err) => panic!("target addr: {err}"),
        };

        let proxy = match ImpairmentProxy::start(
            target_addr,
            LinkProfile {
                blackhole: true,
                ..LinkProfile::default()
            },
            7,
        )
        .await
        {
            Ok(p) => p,
            Err(err) => panic!("proxy start: {err}"),
        };

        let sender = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => s,
            Err(err) => panic!("bind sender: {err}"),
        };
        assert!(sender.send_to(b"blocked", proxy.proxy_addr()).await.is_ok());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(proxy.stats().dropped_packets, 1);
        assert_eq!(proxy.stats().forwarded_packets, 0);

        proxy.set_blackhole(false);
        assert!(sender.send_to(b"allowed", proxy.proxy_addr()).await.is_ok());
        let mut buf = [0_u8; 32];
        let recv_res =
            tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buf)).await;
        let Ok(Ok((n, _))) = recv_res else {
            panic!("expected forwarded packet after disabling blackhole");
        };
        assert_eq!(&buf[..n], b"allowed");
        assert_eq!(proxy.stats().forwarded_packets, 1);
        drop(proxy);
    }
}
