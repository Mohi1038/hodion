//! Multipath QUIC configuration, affinity, and per-path stats types.

mod config;

pub use config::{MultipathAffinity, MultipathConfig, MultipathPathStats, MultipathPathStatus};
