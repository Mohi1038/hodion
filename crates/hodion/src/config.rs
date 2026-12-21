//! Validated runtime configuration, environment overrides, and secure keypair
//! file persistence for HODION nodes.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::time::Duration;

use hodion_core::{
    EndpointFilterPolicy, Keypair, PathManagerConfig, RecoveryPolicy, SchedulerPolicy,
};
use hodion_transport::{MultipathConfig, QuicConfig};
use thiserror::Error;
use zeroize::Zeroize;

use crate::error::HodionError;

const SECRET_SEED_LEN: usize = 32;
const SECRET_HEX_LEN: usize = SECRET_SEED_LEN * 2;

/// Error returned when validating [`NodeConfig`], parsing environment
/// overrides, or reading/writing keypair files.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ConfigError {
    /// A bind address string could not be parsed as a [`SocketAddr`].
    #[error("invalid bind address `{0}`")]
    InvalidBindAddr(String),
    /// A configuration field violated a safety or bounds invariant.
    #[error("invalid config value for `{key}`: {detail}")]
    InvalidValue {
        /// Field or environment variable name.
        key: &'static str,
        /// Human-readable reason the value was rejected.
        detail: String,
    },
    /// Filesystem I/O failed while reading or writing a keypair file.
    #[error("keypair file I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A persisted keypair file did not contain valid 32-byte hex material.
    #[error("invalid keypair file format: {0}")]
    InvalidKeyFormat(String),
    /// A pluggable keystore backend (e.g., OS keychain) reported an error.
    #[error("keystore error: {0}")]
    KeyStore(String),
}

/// Top-level validated configuration shared across [`crate::Node`] and
/// [`crate::MultipathNode`].
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Local UDP socket address to bind.
    pub bind_addr: SocketAddr,
    /// Single-path `quinn` QUIC configuration.
    pub quic: QuicConfig,
    /// Concurrent `noq` Multipath QUIC configuration.
    pub multipath: MultipathConfig,
    /// Default intent-driven multipath scheduling policy.
    pub scheduler: SchedulerPolicy,
    /// Automatic outage recovery policy for single-path sessions.
    pub recovery: RecoveryPolicy,
    /// Policy filtering untrusted candidate peer endpoints before dialing.
    pub endpoint_filter: EndpointFilterPolicy,
    /// Autonomous path-manager and background health-monitoring settings.
    pub path_manager: PathManagerConfig,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            quic: QuicConfig::default(),
            multipath: MultipathConfig::default(),
            scheduler: SchedulerPolicy::default(),
            recovery: RecoveryPolicy::default(),
            endpoint_filter: EndpointFilterPolicy::default(),
            path_manager: PathManagerConfig::default(),
        }
    }
}

impl NodeConfig {
    /// Validates all safety and resource bounds in this configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidValue`] if any field is out of bounds.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.quic.max_idle_timeout.is_zero() {
            return Err(ConfigError::InvalidValue {
                key: "quic.max_idle_timeout",
                detail: "must be greater than zero".to_owned(),
            });
        }
        if let Some(keep_alive) = self.quic.keep_alive_interval
            && keep_alive >= self.quic.max_idle_timeout
        {
            return Err(ConfigError::InvalidValue {
                key: "quic.keep_alive_interval",
                detail: "must be strictly less than quic.max_idle_timeout".to_owned(),
            });
        }
        if self.quic.max_concurrent_bidi_streams == 0 {
            return Err(ConfigError::InvalidValue {
                key: "quic.max_concurrent_bidi_streams",
                detail: "must be at least 1".to_owned(),
            });
        }
        if self.multipath.max_idle_timeout.is_zero() {
            return Err(ConfigError::InvalidValue {
                key: "multipath.max_idle_timeout",
                detail: "must be greater than zero".to_owned(),
            });
        }
        if let Some(keep_alive) = self.multipath.keep_alive_interval
            && keep_alive >= self.multipath.max_idle_timeout
        {
            return Err(ConfigError::InvalidValue {
                key: "multipath.keep_alive_interval",
                detail: "must be strictly less than multipath.max_idle_timeout".to_owned(),
            });
        }
        if self.multipath.max_concurrent_bidi_streams == 0 {
            return Err(ConfigError::InvalidValue {
                key: "multipath.max_concurrent_bidi_streams",
                detail: "must be at least 1".to_owned(),
            });
        }
        if self.multipath.max_concurrent_paths < 1 {
            return Err(ConfigError::InvalidValue {
                key: "multipath.max_concurrent_paths",
                detail: "must be at least 1".to_owned(),
            });
        }
        if self.endpoint_filter.max_candidates_per_peer < 1 {
            return Err(ConfigError::InvalidValue {
                key: "endpoint_filter.max_candidates_per_peer",
                detail: "must be at least 1".to_owned(),
            });
        }
        if self.path_manager.health_poll_interval.is_zero() {
            return Err(ConfigError::InvalidValue {
                key: "path_manager.health_poll_interval",
                detail: "must be greater than zero".to_owned(),
            });
        }
        if self.path_manager.interface_poll_interval.is_zero() {
            return Err(ConfigError::InvalidValue {
                key: "path_manager.interface_poll_interval",
                detail: "must be greater than zero".to_owned(),
            });
        }
        if self.path_manager.max_managed_paths < 1 {
            return Err(ConfigError::InvalidValue {
                key: "path_manager.max_managed_paths",
                detail: "must be at least 1".to_owned(),
            });
        }
        Ok(())
    }

    /// Loads defaults overridden by supported `HODION_*` environment variables
    /// and validates the resulting configuration.
    ///
    /// Recognized variables:
    /// - `HODION_BIND_ADDR` — UDP [`SocketAddr`] (e.g. `127.0.0.1:4433`).
    /// - `HODION_IDLE_TIMEOUT_MS` — idle timeout in milliseconds (`> 0`).
    /// - `HODION_MAX_PATHS` — max concurrent multipath paths (`>= 1`).
    /// - `HODION_STRICT_METERED_GUARD` — `true`/`false`/`1`/`0`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any set environment variable fails to parse
    /// or the resulting configuration fails [`Self::validate`].
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    fn from_env_with<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();

        if let Some(raw) = lookup("HODION_BIND_ADDR") {
            cfg.bind_addr = raw
                .trim()
                .parse::<SocketAddr>()
                .map_err(|_| ConfigError::InvalidBindAddr(raw))?;
        }

        if let Some(raw) = lookup("HODION_IDLE_TIMEOUT_MS") {
            let ms = raw
                .trim()
                .parse::<u64>()
                .map_err(|err| ConfigError::InvalidValue {
                    key: "HODION_IDLE_TIMEOUT_MS",
                    detail: err.to_string(),
                })?;
            let timeout = Duration::from_millis(ms);
            cfg.quic.max_idle_timeout = timeout;
            cfg.multipath.max_idle_timeout = timeout;
            if let Some(ka) = cfg.quic.keep_alive_interval
                && ka >= timeout
            {
                cfg.quic.keep_alive_interval = None;
            }
            if let Some(ka) = cfg.multipath.keep_alive_interval
                && ka >= timeout
            {
                cfg.multipath.keep_alive_interval = None;
            }
        }

        if let Some(raw) = lookup("HODION_MAX_PATHS") {
            let max_paths = raw
                .trim()
                .parse::<u32>()
                .map_err(|err| ConfigError::InvalidValue {
                    key: "HODION_MAX_PATHS",
                    detail: err.to_string(),
                })?;
            cfg.multipath.max_concurrent_paths = max_paths;
        }

        if let Some(raw) = lookup("HODION_STRICT_METERED_GUARD") {
            let strict = match raw.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(ConfigError::InvalidValue {
                        key: "HODION_STRICT_METERED_GUARD",
                        detail: format!("expected true/false/1/0, got `{raw}`"),
                    });
                }
            };
            if let SchedulerPolicy::IntentAware(ref mut inner) = cfg.scheduler {
                inner.strict_metered_guard = strict;
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }
}

/// Persists an Ed25519 [`Keypair`] seed to `path` as 64 lowercase hexadecimal
/// characters with restrictive owner-only permissions (`0o600` on Unix).
///
/// Temporary secret buffers are zeroized before returning.
///
/// # Errors
///
/// Returns [`ConfigError::Io`] if creating, writing, or setting permissions
/// on the file fails.
pub fn save_keypair_file(path: &Path, keypair: &Keypair) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut seed = keypair.to_secret_bytes();
    let mut hex = encode_lower_hex(&seed);
    seed.zeroize();

    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = options.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(hex.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();

    hex.zeroize();
    write_res?;
    Ok(())
}

/// Loads an Ed25519 [`Keypair`] from a file written by [`save_keypair_file`].
///
/// Leading and trailing ASCII whitespace is trimmed before validating that the
/// file holds exactly 64 hexadecimal characters (32 raw seed bytes). Temporary
/// secret buffers are zeroized before returning.
///
/// # Errors
///
/// Returns [`ConfigError::Io`] on filesystem failure, or
/// [`ConfigError::InvalidKeyFormat`] if the contents are malformed.
pub fn load_keypair_file(path: &Path) -> Result<Keypair, ConfigError> {
    let mut contents = fs::read_to_string(path)?;
    let trimmed = contents.trim();
    let decode_res = decode_secret_hex(trimmed);
    contents.zeroize();

    let mut seed = decode_res?;
    let keypair = Keypair::from_secret_bytes(seed);
    seed.zeroize();
    Ok(keypair)
}

/// Loads an existing Ed25519 [`Keypair`] from `path`, or generates and persists
/// a new one with owner-only permissions if the file does not exist yet.
///
/// # Errors
///
/// Returns [`HodionError::Config`] on I/O or format errors, or
/// [`HodionError::Identity`] if OS randomness fails during generation.
pub fn load_or_generate_keypair(path: &Path) -> Result<Keypair, HodionError> {
    if path.exists() {
        return Ok(load_keypair_file(path)?);
    }
    let keypair = Keypair::generate()?;
    save_keypair_file(path, &keypair)?;
    Ok(keypair)
}

fn encode_lower_hex(bytes: &[u8; SECRET_SEED_LEN]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(SECRET_HEX_LEN);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_secret_hex(s: &str) -> Result<[u8; SECRET_SEED_LEN], ConfigError> {
    let bytes = s.as_bytes();
    if bytes.len() != SECRET_HEX_LEN {
        return Err(ConfigError::InvalidKeyFormat(format!(
            "expected {SECRET_HEX_LEN} hex characters, got {}",
            bytes.len()
        )));
    }
    let mut out = [0_u8; SECRET_SEED_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_nibble(bytes[i * 2], i * 2)?;
        let lo = decode_nibble(bytes[i * 2 + 1], i * 2 + 1)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_nibble(b: u8, index: usize) -> Result<u8, ConfigError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ConfigError::InvalidKeyFormat(format!(
            "non-hex byte 0x{b:02x} at index {index}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hodion-config-test-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
        dir
    }

    #[test]
    fn default_config_is_valid_and_bounds_are_enforced() {
        let cfg = NodeConfig::default();
        assert!(cfg.validate().is_ok());

        let mut bad = cfg.clone();
        bad.quic.max_idle_timeout = Duration::ZERO;
        assert!(matches!(
            bad.validate(),
            Err(ConfigError::InvalidValue {
                key: "quic.max_idle_timeout",
                ..
            })
        ));

        let mut bad = cfg.clone();
        bad.quic.keep_alive_interval = Some(bad.quic.max_idle_timeout);
        assert!(matches!(
            bad.validate(),
            Err(ConfigError::InvalidValue {
                key: "quic.keep_alive_interval",
                ..
            })
        ));

        let mut bad = cfg.clone();
        bad.quic.max_concurrent_bidi_streams = 0;
        assert!(matches!(
            bad.validate(),
            Err(ConfigError::InvalidValue {
                key: "quic.max_concurrent_bidi_streams",
                ..
            })
        ));

        let mut bad = cfg.clone();
        bad.multipath.max_concurrent_paths = 0;
        assert!(matches!(
            bad.validate(),
            Err(ConfigError::InvalidValue {
                key: "multipath.max_concurrent_paths",
                ..
            })
        ));

        let mut bad = cfg.clone();
        bad.endpoint_filter.max_candidates_per_peer = 0;
        assert!(matches!(
            bad.validate(),
            Err(ConfigError::InvalidValue {
                key: "endpoint_filter.max_candidates_per_peer",
                ..
            })
        ));

        let mut bad = cfg.clone();
        bad.path_manager.health_poll_interval = Duration::ZERO;
        assert!(matches!(
            bad.validate(),
            Err(ConfigError::InvalidValue {
                key: "path_manager.health_poll_interval",
                ..
            })
        ));

        let mut bad = cfg.clone();
        bad.path_manager.interface_poll_interval = Duration::ZERO;
        assert!(matches!(
            bad.validate(),
            Err(ConfigError::InvalidValue {
                key: "path_manager.interface_poll_interval",
                ..
            })
        ));

        let mut bad = cfg;
        bad.path_manager.max_managed_paths = 0;
        assert!(matches!(
            bad.validate(),
            Err(ConfigError::InvalidValue {
                key: "path_manager.max_managed_paths",
                ..
            })
        ));
    }

    #[test]
    fn from_env_with_parses_overrides_and_rejects_invalid_values() {
        let mut vars = HashMap::new();
        vars.insert("HODION_BIND_ADDR", "127.0.0.1:4555".to_owned());
        vars.insert("HODION_IDLE_TIMEOUT_MS", "5000".to_owned());
        vars.insert("HODION_MAX_PATHS", "8".to_owned());
        vars.insert("HODION_STRICT_METERED_GUARD", "true".to_owned());

        let cfg = NodeConfig::from_env_with(|k| vars.get(k).cloned())
            .unwrap_or_else(|e| panic!("from_env_with failed: {e}"));
        assert_eq!(cfg.bind_addr.port(), 4555);
        assert_eq!(cfg.quic.max_idle_timeout, Duration::from_millis(5000));
        assert_eq!(cfg.multipath.max_idle_timeout, Duration::from_millis(5000));
        assert_eq!(cfg.quic.keep_alive_interval, None);
        assert_eq!(cfg.multipath.max_concurrent_paths, 8);
        assert!(matches!(
            cfg.scheduler,
            SchedulerPolicy::IntentAware(inner) if inner.strict_metered_guard
        ));

        let bad_addr = NodeConfig::from_env_with(|k| {
            (k == "HODION_BIND_ADDR").then(|| "not-an-addr".to_owned())
        });
        assert!(matches!(bad_addr, Err(ConfigError::InvalidBindAddr(_))));

        let bad_guard = NodeConfig::from_env_with(|k| {
            (k == "HODION_STRICT_METERED_GUARD").then(|| "maybe".to_owned())
        });
        assert!(matches!(
            bad_guard,
            Err(ConfigError::InvalidValue {
                key: "HODION_STRICT_METERED_GUARD",
                ..
            })
        ));

        let zero_paths =
            NodeConfig::from_env_with(|k| (k == "HODION_MAX_PATHS").then(|| "0".to_owned()));
        assert!(matches!(
            zero_paths,
            Err(ConfigError::InvalidValue {
                key: "multipath.max_concurrent_paths",
                ..
            })
        ));
    }

    #[test]
    fn keypair_file_roundtrip_permissions_and_malformed_rejection() {
        let dir = unique_temp_dir("roundtrip");
        let key_path = dir.join("nested").join("node.key");

        let kp1 = load_or_generate_keypair(&key_path)
            .unwrap_or_else(|e| panic!("generate/save failed: {e}"));
        let kp2 =
            load_or_generate_keypair(&key_path).unwrap_or_else(|e| panic!("reload failed: {e}"));
        assert_eq!(kp1.peer_id(), kp2.peer_id());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path)
                .unwrap_or_else(|e| panic!("metadata failed: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let bad_path = dir.join("truncated.key");
        fs::write(&bad_path, "deadbeef\n").unwrap_or_else(|e| panic!("write failed: {e}"));
        assert!(matches!(
            load_keypair_file(&bad_path),
            Err(ConfigError::InvalidKeyFormat(_))
        ));

        let non_hex_path = dir.join("nonhex.key");
        let mut bad_hex = "a".repeat(64);
        bad_hex.replace_range(10..11, "g");
        fs::write(&non_hex_path, bad_hex).unwrap_or_else(|e| panic!("write failed: {e}"));
        assert!(matches!(
            load_keypair_file(&non_hex_path),
            Err(ConfigError::InvalidKeyFormat(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
