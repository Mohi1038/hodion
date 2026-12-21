//! Pluggable identity key storage abstraction with file and macOS Keychain
//! backends.

use std::fs;
use std::path::PathBuf;

use hodion_core::Keypair;

use crate::config::{ConfigError, load_keypair_file, save_keypair_file};
use crate::error::HodionError;

/// Storage backend for a local node's Ed25519 [`Keypair`].
pub trait KeyStore: Send + Sync {
    /// Loads a stored keypair, returning `Ok(None)` if no identity has been
    /// saved yet.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if storage access or key decoding fails.
    fn load(&self) -> Result<Option<Keypair>, ConfigError>;

    /// Persists `keypair` securely in this backend.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if persisting the key fails.
    fn save(&self, keypair: &Keypair) -> Result<(), ConfigError>;

    /// Deletes any stored keypair (succeeding if already absent).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if deleting the entry fails.
    fn delete(&self) -> Result<(), ConfigError>;

    /// Loads an existing identity or generates, persists, and returns a new
    /// random [`Keypair`].
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Config`] on storage failure or
    /// [`HodionError::Identity`] if OS randomness fails during generation.
    fn load_or_generate(&self) -> Result<Keypair, HodionError> {
        if let Some(kp) = self.load()? {
            return Ok(kp);
        }
        let kp = Keypair::generate()?;
        self.save(&kp)?;
        Ok(kp)
    }
}

/// Owner-only (`0o600` on Unix) hex-seed file implementation of [`KeyStore`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FileKeyStore {
    path: PathBuf,
}

impl FileKeyStore {
    /// Creates a file-backed keystore targeting `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl KeyStore for FileKeyStore {
    fn load(&self) -> Result<Option<Keypair>, ConfigError> {
        if !self.path.exists() {
            return Ok(None);
        }
        Ok(Some(load_keypair_file(&self.path)?))
    }

    fn save(&self, keypair: &Keypair) -> Result<(), ConfigError> {
        save_keypair_file(&self.path, keypair)
    }

    fn delete(&self) -> Result<(), ConfigError> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(ConfigError::Io(err)),
        }
    }
}

/// macOS Keychain implementation of [`KeyStore`] delegating to
/// `/usr/bin/security` generic-password entries (zero `unsafe` code).
///
/// On non-macOS platforms, all methods return [`ConfigError::KeyStore`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct MacosKeychainStore {
    service: String,
    account: String,
}

impl MacosKeychainStore {
    /// Targets the generic-password entry identified by `(service, account)`.
    #[must_use]
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
        }
    }
}

impl KeyStore for MacosKeychainStore {
    #[cfg(target_os = "macos")]
    fn load(&self) -> Result<Option<Keypair>, ConfigError> {
        use zeroize::Zeroize;

        let output = std::process::Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                &self.service,
                "-a",
                &self.account,
                "-w",
            ])
            .output()?;
        // Exit code 44 == errSecItemNotFound.
        if output.status.code() == Some(44) {
            return Ok(None);
        }
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ConfigError::KeyStore(stderr.trim().to_owned()));
        }
        let mut raw = String::from_utf8(output.stdout)
            .map_err(|_| ConfigError::InvalidKeyFormat("non-UTF-8 keychain secret".to_owned()))?;
        let res = decode_seed_hex(raw.trim());
        raw.zeroize();
        let mut seed = res?;
        let kp = Keypair::from_secret_bytes(seed);
        seed.zeroize();
        Ok(Some(kp))
    }

    #[cfg(target_os = "macos")]
    fn save(&self, keypair: &Keypair) -> Result<(), ConfigError> {
        use std::io::Write;
        use std::process::Stdio;
        use zeroize::Zeroize;

        let mut seed = keypair.to_secret_bytes();
        let mut hex = encode_seed_hex(&seed);
        seed.zeroize();

        let cmd_res = format_keychain_add_command(&self.service, &self.account, &hex);
        hex.zeroize();
        let mut cmd_line = cmd_res?;

        let spawn_res = std::process::Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match spawn_res {
            Ok(child) => child,
            Err(err) => {
                cmd_line.zeroize();
                return Err(err.into());
            }
        };

        let write_res = child.stdin.take().map_or_else(
            || Err(std::io::Error::other("missing stdin pipe for security -i")),
            |mut stdin| {
                let res = stdin.write_all(cmd_line.as_bytes());
                let flush = stdin.flush();
                res.and(flush)
            },
        );
        cmd_line.zeroize();
        write_res?;

        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ConfigError::KeyStore(stderr.trim().to_owned()));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn delete(&self) -> Result<(), ConfigError> {
        let output = std::process::Command::new("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                &self.service,
                "-a",
                &self.account,
            ])
            .output()?;
        if output.status.code() == Some(44) || output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(ConfigError::KeyStore(stderr.trim().to_owned()))
    }

    #[cfg(not(target_os = "macos"))]
    fn load(&self) -> Result<Option<Keypair>, ConfigError> {
        Err(ConfigError::KeyStore(
            "macOS Keychain is only supported on macOS".to_owned(),
        ))
    }

    #[cfg(not(target_os = "macos"))]
    fn save(&self, _keypair: &Keypair) -> Result<(), ConfigError> {
        Err(ConfigError::KeyStore(
            "macOS Keychain is only supported on macOS".to_owned(),
        ))
    }

    #[cfg(not(target_os = "macos"))]
    fn delete(&self) -> Result<(), ConfigError> {
        Err(ConfigError::KeyStore(
            "macOS Keychain is only supported on macOS".to_owned(),
        ))
    }
}

/// Formats an `add-generic-password` command line for `/usr/bin/security -i`
/// stdin so the secret never appears in process `argv`.
///
/// Rejects empty identifiers or characters that could alter `security -i`
/// quoting or inject a second command line.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn format_keychain_add_command(
    service: &str,
    account: &str,
    hex_secret: &str,
) -> Result<String, ConfigError> {
    for (label, value) in [("service", service), ("account", account)] {
        if value.is_empty() {
            return Err(ConfigError::KeyStore(format!(
                "keychain {label} must not be empty"
            )));
        }
        if value
            .chars()
            .any(|c| matches!(c, '\0' | '\n' | '\r' | '"' | '\'' | '\\'))
        {
            return Err(ConfigError::KeyStore(format!(
                "keychain {label} contains disallowed control or quote character"
            )));
        }
    }
    Ok(format!(
        "add-generic-password -U -s \"{service}\" -a \"{account}\" -w \"{hex_secret}\"\n"
    ))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn encode_seed_hex(bytes: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn decode_seed_hex(s: &str) -> Result<[u8; 32], ConfigError> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(ConfigError::InvalidKeyFormat(format!(
            "expected 64 hex characters, got {}",
            bytes.len()
        )));
    }
    let mut out = [0_u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_nibble(bytes[i * 2], i * 2)?;
        let lo = decode_nibble(bytes[i * 2 + 1], i * 2 + 1)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    #[test]
    fn file_keystore_lifecycle_and_seed_hex_codec() {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hodion-ks-test-{}-{n}", std::process::id()));
        let path = dir.join("identity.key");
        let store = FileKeyStore::new(&path);

        assert!(matches!(store.load(), Ok(None)));
        let kp1 = store
            .load_or_generate()
            .unwrap_or_else(|e| panic!("load_or_generate failed: {e}"));
        let kp2 = store
            .load()
            .unwrap_or_else(|e| panic!("load failed: {e}"))
            .unwrap_or_else(|| panic!("expected stored keypair"));
        assert_eq!(kp1.peer_id(), kp2.peer_id());

        let hex = encode_seed_hex(&kp1.to_secret_bytes());
        assert_eq!(decode_seed_hex(&hex).ok(), Some(kp1.to_secret_bytes()));
        assert!(decode_seed_hex("abcd").is_err());

        assert!(store.delete().is_ok());
        assert!(store.delete().is_ok());
        assert!(matches!(store.load(), Ok(None)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_keychain_add_command_validates_and_quotes_safely() {
        let secret = "aa".repeat(32);
        let cmd = format_keychain_add_command("hodion.node", "default", &secret)
            .unwrap_or_else(|e| panic!("valid command rejected: {e}"));
        assert_eq!(
            cmd,
            format!("add-generic-password -U -s \"hodion.node\" -a \"default\" -w \"{secret}\"\n")
        );

        for bad in [
            "",
            "bad\nline",
            "bad\rline",
            "bad\0nul",
            "bad\"quote",
            "bad'quote",
            "bad\\slash",
        ] {
            assert!(
                format_keychain_add_command(bad, "acct", &secret).is_err(),
                "expected service rejection for {bad:?}"
            );
            assert!(
                format_keychain_add_command("svc", bad, &secret).is_err(),
                "expected account rejection for {bad:?}"
            );
        }
    }
}
