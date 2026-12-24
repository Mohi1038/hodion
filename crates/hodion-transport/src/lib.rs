//! Transport capability contracts and backend adapters for HODION.
//!
//! # Maturity
//!
//! - **Implemented & Tested (Phases 0–5):**
//!   - [`TransportKind`] honest capability contracts.
//!   - [`QuicEndpoint`], [`QuicConnection`], [`QuicSendStream`],
//!     [`QuicRecvStream`], and [`QuicConfig`] backed by mainline `quinn` with
//!     mutual Ed25519 RFC 7250 Raw Public Key authentication (TLS 1.3, 0-RTT
//!     disabled) and RFC 9000 socket rebind migration.
//!   - [`MultipathEndpoint`], [`MultipathConnection`],
//!     [`MultipathSendStream`], [`MultipathRecvStream`], and
//!     [`MultipathConfig`] backed by `noq` (`draft-ietf-quic-multipath`)
//!     reusing the same RFC 7250 authentication layer.
//!   - Deterministic loopback impairment proxy ([`sim::ImpairmentProxy`]).
//! - **Not Implemented (Optional Future):** [`TransportKind::TcpTls`]
//!   reconnect-only fallback.
//!
//! `quinn`, `noq`, and `rustls` types are deliberately kept private so upper
//! crates remain decoupled from any single transport library.
//!
//! # Quick Example
//!
//! ```
//! use hodion_transport::TransportKind;
//!
//! let quic = TransportKind::Quic.capabilities();
//! assert!(quic.single_path_migration);
//! assert!(!quic.concurrent_multipath);
//!
//! let mp = TransportKind::MultipathQuic.capabilities();
//! assert!(mp.concurrent_multipath);
//!
//! let tcp = TransportKind::TcpTls.capabilities();
//! assert!(tcp.reconnect_only);
//! assert!(!tcp.single_path_migration);
//! ```

#![forbid(unsafe_code)]

mod error;
mod metrics;
mod multipath;
mod quic;
pub mod sim;

use hodion_core::TransportCapabilities;

pub use error::TransportError;
pub use multipath::{
    MultipathAffinity, MultipathConfig, MultipathConnection, MultipathEndpoint, MultipathPathStats,
    MultipathPathStatus, MultipathRecvStream, MultipathSendStream,
};
pub use quic::{QuicConfig, QuicConnection, QuicEndpoint, QuicRecvStream, QuicSendStream};

/// Supported transport protocol families modeled by HODION.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum TransportKind {
    /// Standard single-path QUIC (RFC 9000) with client-initiated connection
    /// migration (`PATH_CHALLENGE`/`PATH_RESPONSE`).
    Quic,
    /// Multipath QUIC (`draft-ietf-quic-multipath`) supporting simultaneous
    /// transmission across multiple 4-tuples with per-path congestion control.
    MultipathQuic,
    /// TCP with TLS 1.3 fallback for environments that block UDP.
    /// Does not support in-place migration, datagrams, or packet multipath.
    TcpTls,
}

impl TransportKind {
    /// Returns the honest capability guarantees for this transport family.
    #[must_use]
    pub const fn capabilities(self) -> TransportCapabilities {
        match self {
            Self::Quic => TransportCapabilities {
                concurrent_multipath: false,
                single_path_migration: true,
                datagrams: true,
                reconnect_only: false,
            },
            Self::MultipathQuic => TransportCapabilities {
                concurrent_multipath: true,
                single_path_migration: true,
                datagrams: true,
                reconnect_only: false,
            },
            Self::TcpTls => TransportCapabilities {
                concurrent_multipath: false,
                single_path_migration: false,
                datagrams: false,
                reconnect_only: true,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_capabilities_contract() {
        assert_eq!(
            TransportKind::Quic.capabilities(),
            TransportCapabilities {
                concurrent_multipath: false,
                single_path_migration: true,
                datagrams: true,
                reconnect_only: false,
            }
        );
    }

    #[test]
    fn multipath_quic_capabilities_contract() {
        assert_eq!(
            TransportKind::MultipathQuic.capabilities(),
            TransportCapabilities {
                concurrent_multipath: true,
                single_path_migration: true,
                datagrams: true,
                reconnect_only: false,
            }
        );
    }

    #[test]
    fn tcp_tls_capabilities_contract() {
        assert_eq!(
            TransportKind::TcpTls.capabilities(),
            TransportCapabilities {
                concurrent_multipath: false,
                single_path_migration: false,
                datagrams: false,
                reconnect_only: true,
            }
        );
    }
}
