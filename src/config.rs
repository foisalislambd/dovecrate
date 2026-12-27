use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use dovecrate::store::{CompressionMode, DEFAULT_QUOTA_BYTES};
use serde::Deserialize;

/// Root configuration loaded from dovecrate.toml.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub tls: TlsSection,
    #[serde(default)]
    pub imap: ImapSection,
    #[serde(default)]
    pub pop3: Pop3Section,
    #[serde(default)]
    pub lmtp: LmtpSection,
    #[serde(default)]
    pub managesieve: ManageSieveSection,
    #[serde(default)]
    pub jmap: JmapSection,
    #[serde(default)]
    pub activesync: ActiveSyncSection,
    #[serde(default)]
    pub outbound: OutboundSection,
    #[serde(default)]
    pub accounts: Vec<BootstrapAccount>,
}

impl Config {
    /// Loads configuration from a TOML file, or returns defaults if path is None.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let cfg = match path {
            Some(p) => {
                let raw = std::fs::read_to_string(p)
                    .with_context(|| format!("failed to read config file {}", p.display()))?;
                toml::from_str(&raw)
                    .with_context(|| format!("failed to parse TOML config {}", p.display()))?
            }
            None => Self::default(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates configuration invariants at startup.
    pub fn validate(&self) -> Result<()> {
        if self.tls.cert_path.is_some() != self.tls.key_path.is_some() {
            bail!("tls.cert_path and tls.key_path must both be set or both omitted");
        }
        if (self.imap.imaps_bind.is_some() || self.pop3.pop3s_bind.is_some())
            && self.tls.cert_path.is_none()
        {
            bail!("imaps_bind / pop3s_bind require tls.cert_path and tls.key_path");
        }
        if self.lmtp.max_message_size == 0 {
            bail!("lmtp.max_message_size must be > 0");
        }
        for acc in &self.accounts {
            if !acc.email.contains('@') {
                bail!("invalid bootstrap account email: {}", acc.email);
            }
        }
        if let Some(secret) = &self.jmap.service_secret {
            if secret.len() < 16 {
                bail!("jmap.service_secret must be at least 16 characters");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub fts_dir: Option<PathBuf>,
    #[serde(default)]
    pub database_url: Option<String>,
    #[serde(default)]
    pub compression: CompressionMode,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            fts_dir: None,
            database_url: None,
            compression: CompressionMode::None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TlsSection {
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImapSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_imap_bind")]
    pub bind: SocketAddr,
    #[serde(default)]
    pub imaps_bind: Option<SocketAddr>,
    #[serde(default = "default_hostname")]
    pub hostname: String,
}

impl Default for ImapSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: default_imap_bind(),
            imaps_bind: None,
            hostname: default_hostname(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Pop3Section {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_pop3_bind")]
    pub bind: SocketAddr,
    #[serde(default)]
    pub pop3s_bind: Option<SocketAddr>,
    #[serde(default = "default_hostname")]
    pub hostname: String,
}

impl Default for Pop3Section {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: default_pop3_bind(),
            pop3s_bind: None,
            hostname: default_hostname(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LmtpSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_lmtp_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_hostname")]
    pub hostname: String,
    #[serde(default = "default_max_msg_size")]
    pub max_message_size: usize,
}

impl Default for LmtpSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: default_lmtp_bind(),
            hostname: default_hostname(),
            max_message_size: default_max_msg_size(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManageSieveSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_sieve_bind")]
    pub bind: SocketAddr,
}

impl Default for ManageSieveSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: default_sieve_bind(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct JmapSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_jmap_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_jmap_base_url")]
    pub base_url: String,
    /// Shared secret for mailox service auth (Bearer + X-Dovecrate-Account).
    /// Prefer the `DOVECRATE_JMAP_SERVICE_SECRET` env var over the config file.
    #[serde(default)]
    pub service_secret: Option<String>,
}

impl Default for JmapSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: default_jmap_bind(),
            base_url: default_jmap_base_url(),
            service_secret: None,
        }
    }
}

/// Exchange `ActiveSync` basic mail sync + Autodiscover, served on
/// the same HTTP listener as JMAP (`[jmap] bind`) so the mail host's
/// TLS reverse proxy can route `/Microsoft-Server-ActiveSync` and
/// `/autodiscover/*` to it.
#[derive(Debug, Clone, Deserialize)]
pub struct ActiveSyncSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Public base URL advertised by Autodiscover, e.g.
    /// `https://mail.example.com`. Omit to derive it from the
    /// request Host and `X-Forwarded-Proto` headers.
    #[serde(default)]
    pub public_url: Option<String>,
}

impl Default for ActiveSyncSection {
    fn default() -> Self {
        Self {
            enabled: true,
            public_url: None,
        }
    }
}

/// Relay for outbound mail: Sieve-generated mail (vacation replies,
/// redirects) and JMAP `EmailSubmission/set` (webmail send).
/// In the mailox stack this is mxwire on the internal network, which
/// relay-authorizes dovecrate via `trusted_relay_networks`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OutboundSection {
    /// `host:port` of the SMTP relay, e.g. `mxwire:25`. The
    /// `DOVECRATE_OUTBOUND_SMTP_ADDR` env var overrides this.
    #[serde(default)]
    pub smtp_addr: Option<String>,
    /// EHLO domain; defaults to the LMTP hostname.
    #[serde(default)]
    pub helo_domain: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BootstrapAccount {
    pub email: String,
    /// Plaintext (Argon2id-hashed before storage; keep this file 0600) or an
    /// existing Argon2 PHC string (`$argon2id$...`, stored as-is). Prefer
    /// provisioning hashes via mailox/DB and removing bootstrap accounts.
    pub password: String,
    #[serde(default = "default_quota")]
    pub quota_bytes: u64,
    #[serde(default = "default_true")]
    pub imap_access: bool,
    #[serde(default = "default_true")]
    pub pop3_access: bool,
    #[serde(default = "default_true")]
    pub sieve_access: bool,
    #[serde(default = "default_true")]
    pub dav_access: bool,
    #[serde(default = "default_true")]
    pub jmap_access: bool,
}

fn default_true() -> bool {
    true
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("./dovecrate-data")
}
fn default_hostname() -> String {
    "localhost".into()
}
fn default_imap_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 1143))
}
fn default_pop3_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 1100))
}
fn default_lmtp_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 2424))
}
fn default_sieve_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 4190))
}
fn default_jmap_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}
fn default_jmap_base_url() -> String {
    "http://127.0.0.1:8080".into()
}
fn default_max_msg_size() -> usize {
    50 * 1024 * 1024
}
fn default_quota() -> u64 {
    DEFAULT_QUOTA_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_catches_incomplete_tls_and_bad_email() {
        let mut cfg = Config::default();
        assert!(cfg.validate().is_ok());

        cfg.tls.cert_path = Some(PathBuf::from("/tmp/cert.pem"));
        assert!(cfg.validate().is_err());

        cfg.tls.cert_path = None;
        cfg.imap.imaps_bind = Some(SocketAddr::from(([127, 0, 0, 1], 1993)));
        assert!(cfg.validate().is_err());

        cfg.imap.imaps_bind = None;
        cfg.accounts.push(BootstrapAccount {
            email: "not-an-email".into(),
            password: "x".into(),
            quota_bytes: 100,
            imap_access: true,
            pop3_access: true,
            sieve_access: true,
            dav_access: true,
            jmap_access: true,
        });
        assert!(cfg.validate().is_err());
    }
}
