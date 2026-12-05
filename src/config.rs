use clap::Parser;
use serde::Deserialize;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

pub const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Parser)]
#[command(
    name = "pqc-tls-proxy-connector",
    version,
    about = "Fail-closed hybrid TLS 1.3 reverse proxy for OriginTrail DKG V10"
)]
pub struct Cli {
    /// Optional TOML config file. CLI flags override file values.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Local listen address. Default: 127.0.0.1:8900.
    #[arg(long)]
    pub listen: Option<String>,

    /// Upstream DKG HTTPS base URL, e.g. https://dkg.example.com:9200.
    #[arg(long)]
    pub upstream: Option<String>,

    /// Optional HTTPS/mTLS listener. When set it replaces the plaintext listener.
    #[arg(long)]
    pub mtls_listen: Option<String>,

    /// PEM server certificate chain for the mTLS listener.
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,

    /// PEM server private key for the mTLS listener.
    #[arg(long)]
    pub tls_key: Option<PathBuf>,

    /// PEM CA bundle used to verify client certificates.
    #[arg(long)]
    pub client_ca: Option<PathBuf>,

    /// PEM CRL bundle used to reject revoked client certificates.
    #[arg(long)]
    pub client_crl: Option<PathBuf>,

    /// Reload client CA/CRL files after this many seconds (0 = disabled).
    #[arg(long, default_value_t = 0)]
    pub client_material_reload_secs: u64,

    /// With --client-ca, allow clients without a certificate (still TLS).
    #[arg(long)]
    pub allow_unauthenticated_clients: bool,

    /// Allow X25519 fallback for a transition period. Off by default.
    #[arg(long)]
    pub allow_legacy_tls: bool,

    /// Allow a loopback HTTP upstream for local DKG dev nodes. Off by default.
    #[arg(long)]
    pub allow_plaintext_upstream: bool,

    /// Additional PEM CA bundle for a private DKG deployment.
    #[arg(long)]
    pub ca_file: Option<PathBuf>,

    /// Optional SHA-256 pin of the upstream leaf certificate SPKI (64 hex chars).
    #[arg(long)]
    pub upstream_spki_sha256: Option<String>,

    /// Require the upstream leaf certificate to use an ML-DSA signature.
    #[arg(long)]
    pub require_pqc_cert: bool,

    /// Upstream DKG bearer token. Prefer the environment variable.
    #[arg(long, env = "DKG_BEARER_TOKEN", hide_env_values = true)]
    pub bearer_token: Option<String>,

    /// Optional local client token, required as X-PQC-Proxy-Token.
    #[arg(long, env = "DKG_PQC_PROXY_CLIENT_TOKEN", hide_env_values = true)]
    pub client_token: Option<String>,

    /// Explicitly run without upstream bearer auth (local development only).
    #[arg(long)]
    pub no_upstream_auth: bool,

    /// Maximum buffered request/response body size in bytes (default 10 MiB).
    #[arg(long)]
    pub max_body_bytes: Option<usize>,

    /// Per-request upstream timeout in seconds (default 30).
    #[arg(long)]
    pub timeout_secs: Option<u64>,

    /// Global request budget per minute; 0 disables the limiter.
    #[arg(long)]
    pub rate_limit_per_minute: Option<u32>,

    /// Per-client (mTLS fingerprint or peer IP) budget per minute.
    #[arg(long)]
    pub rate_limit_per_client_per_minute: Option<u32>,

    /// Offer HTTP/2 via ALPN and use it when the upstream selects h2.
    #[arg(long)]
    pub http2_upstream: bool,

    /// Emit one structured info-level audit event per proxied request.
    #[arg(long)]
    pub audit_log: bool,

    /// Print the resolved, redacted configuration and exit.
    #[arg(long)]
    pub print_config: bool,
}

#[derive(Clone)]
pub struct ProxyConfig {
    pub listen: SocketAddr,
    pub mtls_listen: Option<SocketAddr>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub client_ca: Option<PathBuf>,
    pub client_crl: Option<PathBuf>,
    pub client_material_reload_secs: u64,
    pub allow_unauthenticated_clients: bool,
    pub upstream: Url,
    pub allow_legacy_tls: bool,
    pub allow_plaintext_upstream: bool,
    pub ca_file: Option<PathBuf>,
    pub upstream_spki_sha256: Option<String>,
    pub require_pqc_cert: bool,
    pub bearer_token: Option<Zeroizing<String>>,
    pub client_token: Option<Zeroizing<String>>,
    pub max_body_bytes: usize,
    pub timeout: Duration,
    pub rate_limit_per_minute: u32,
    pub rate_limit_per_client_per_minute: u32,
    pub http2_upstream: bool,
    pub audit_log: bool,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("listen", &self.listen)
            .field("mtls_listen", &self.mtls_listen)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key.as_ref().map(|_| "<path>"))
            .field("client_ca", &self.client_ca)
            .field("client_crl", &self.client_crl)
            .field(
                "client_material_reload_secs",
                &self.client_material_reload_secs,
            )
            .field(
                "allow_unauthenticated_clients",
                &self.allow_unauthenticated_clients,
            )
            .field("upstream", &self.upstream.as_str())
            .field("allow_legacy_tls", &self.allow_legacy_tls)
            .field("allow_plaintext_upstream", &self.allow_plaintext_upstream)
            .field("ca_file", &self.ca_file)
            .field("upstream_spki_sha256", &self.upstream_spki_sha256)
            .field("require_pqc_cert", &self.require_pqc_cert)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "client_token",
                &self.client_token.as_ref().map(|_| "<redacted>"),
            )
            .field("max_body_bytes", &self.max_body_bytes)
            .field("timeout", &self.timeout)
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .field(
                "rate_limit_per_client_per_minute",
                &self.rate_limit_per_client_per_minute,
            )
            .field("http2_upstream", &self.http2_upstream)
            .field("audit_log", &self.audit_log)
            .finish()
    }
}

impl ProxyConfig {
    pub fn from_cli(cli: Cli) -> Result<Self, ConfigError> {
        let file = match &cli.config {
            Some(path) => {
                let text = std::fs::read_to_string(path)?;
                toml::from_str::<FileConfig>(&text)?
            }
            None => FileConfig::default(),
        };

        let listen_raw = cli
            .listen
            .or(file.listen)
            .unwrap_or_else(|| "127.0.0.1:8900".to_string());
        let listen: SocketAddr = listen_raw
            .parse()
            .map_err(|error| ConfigError::InvalidListen(listen_raw.clone(), error))?;

        let mtls_listen = cli
            .mtls_listen
            .or(file.mtls_listen)
            .map(|value| {
                value
                    .parse::<SocketAddr>()
                    .map_err(|error| ConfigError::InvalidMtlsListen(value.clone(), error))
            })
            .transpose()?;
        let tls_cert = cli.tls_cert.or(file.tls_cert);
        let tls_key = cli.tls_key.or(file.tls_key);
        if tls_cert.is_some() != tls_key.is_some() {
            return Err(ConfigError::TlsMaterialIncomplete);
        }
        if mtls_listen.is_none() && (tls_cert.is_some() || tls_key.is_some()) {
            return Err(ConfigError::TlsMaterialWithoutListener);
        }
        for path in [&tls_cert, &tls_key, &cli.client_ca, &file.client_ca]
            .into_iter()
            .flatten()
        {
            if !path.is_file() {
                return Err(ConfigError::MissingTlsMaterial(path.clone()));
            }
        }
        let client_ca = cli.client_ca.or(file.client_ca);
        if client_ca.is_some() && mtls_listen.is_none() {
            return Err(ConfigError::ClientCaWithoutListener);
        }
        let client_crl = cli.client_crl.or(file.client_crl);
        if let Some(client_crl) = &client_crl {
            if !client_crl.is_file() {
                return Err(ConfigError::MissingTlsMaterial(client_crl.clone()));
            }
            if client_ca.is_none() {
                return Err(ConfigError::ClientCrlWithoutCa);
            }
        }
        let allow_unauthenticated_clients = cli.allow_unauthenticated_clients
            || file.allow_unauthenticated_clients.unwrap_or(false);
        if allow_unauthenticated_clients && client_ca.is_none() {
            return Err(ConfigError::UnauthenticatedWithoutClientCa);
        }
        let client_material_reload_secs = if cli.client_material_reload_secs > 0 {
            cli.client_material_reload_secs
        } else {
            file.client_material_reload_secs.unwrap_or(0)
        };
        if client_material_reload_secs > 0 && client_ca.is_none() {
            return Err(ConfigError::ReloadWithoutClientCa);
        }

        let allow_plaintext_upstream =
            cli.allow_plaintext_upstream || file.allow_plaintext_upstream.unwrap_or(false);
        let upstream_raw = cli
            .upstream
            .or(file.upstream)
            .ok_or(ConfigError::MissingUpstream)?;
        let upstream = Url::parse(&upstream_raw)
            .map_err(|error| ConfigError::InvalidUpstream(upstream_raw.clone(), error))?;
        if upstream.scheme() != "https"
            && !(upstream.scheme() == "http" && allow_plaintext_upstream)
        {
            return Err(ConfigError::InsecureUpstream(upstream_raw));
        }
        if upstream.scheme() == "http"
            && !matches!(
                upstream.host_str(),
                Some("127.0.0.1") | Some("localhost") | Some("::1") | Some("[::1]")
            )
        {
            return Err(ConfigError::PlaintextUpstreamNotLoopback);
        }
        if upstream.query().is_some() || upstream.fragment().is_some() {
            return Err(ConfigError::UpstreamHasQuery(upstream_raw));
        }

        let allow_legacy_tls = cli.allow_legacy_tls || file.allow_legacy_tls.unwrap_or(false);
        let ca_file = cli.ca_file.or(file.ca_file);
        if let Some(ca_file) = &ca_file {
            if !ca_file.is_file() {
                return Err(ConfigError::MissingCaFile(ca_file.clone()));
            }
        }

        let upstream_spki_sha256 = cli
            .upstream_spki_sha256
            .or(file.upstream_spki_sha256)
            .map(normalize_spki_pin)
            .transpose()?;
        let require_pqc_cert = cli.require_pqc_cert || file.require_pqc_cert.unwrap_or(false);
        if upstream.scheme() == "http" && (upstream_spki_sha256.is_some() || require_pqc_cert) {
            return Err(ConfigError::PlaintextPolicyConflict);
        }

        let bearer_token = normalize_token(cli.bearer_token, "DKG_BEARER_TOKEN")?;
        let no_upstream_auth = cli.no_upstream_auth || file.no_upstream_auth.unwrap_or(false);
        if bearer_token.is_none() && !no_upstream_auth {
            return Err(ConfigError::MissingBearerToken);
        }
        let client_token = normalize_token(cli.client_token, "DKG_PQC_PROXY_CLIENT_TOKEN")?;

        let max_body_bytes = cli
            .max_body_bytes
            .or(file.max_body_bytes)
            .unwrap_or(DEFAULT_MAX_BODY_BYTES);
        if !(1024..=MAX_MAX_BODY_BYTES).contains(&max_body_bytes) {
            return Err(ConfigError::InvalidLimit(max_body_bytes));
        }

        let timeout_secs = cli
            .timeout_secs
            .or(file.timeout_secs)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        if !(1..=600).contains(&timeout_secs) {
            return Err(ConfigError::InvalidTimeout(timeout_secs));
        }

        let rate_limit_per_minute = cli
            .rate_limit_per_minute
            .or(file.rate_limit_per_minute)
            .unwrap_or(0);
        if rate_limit_per_minute > 1_000_000 {
            return Err(ConfigError::InvalidRateLimit(rate_limit_per_minute));
        }
        let rate_limit_per_client_per_minute = cli
            .rate_limit_per_client_per_minute
            .or(file.rate_limit_per_client_per_minute)
            .unwrap_or(0);
        if rate_limit_per_client_per_minute > 1_000_000 {
            return Err(ConfigError::InvalidRateLimit(
                rate_limit_per_client_per_minute,
            ));
        }
        let http2_upstream = cli.http2_upstream || file.http2_upstream.unwrap_or(false);
        let audit_log = cli.audit_log || file.audit_log.unwrap_or(false);

        Ok(Self {
            listen,
            mtls_listen,
            tls_cert,
            tls_key,
            client_ca,
            client_crl,
            client_material_reload_secs,
            allow_unauthenticated_clients,
            upstream,
            allow_legacy_tls,
            allow_plaintext_upstream,
            ca_file,
            upstream_spki_sha256,
            require_pqc_cert,
            bearer_token,
            client_token,
            max_body_bytes,
            timeout: Duration::from_secs(timeout_secs),
            rate_limit_per_minute,
            rate_limit_per_client_per_minute,
            http2_upstream,
            audit_log,
        })
    }

    pub fn redacted_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "listen": self.listen.to_string(),
            "mtlsListen": self.mtls_listen.map(|value| value.to_string()),
            "tlsCert": self.tls_cert.as_ref().map(|path| path.display().to_string()),
            "clientCa": self.client_ca.as_ref().map(|path| path.display().to_string()),
            "clientCrl": self.client_crl.as_ref().map(|path| path.display().to_string()),
            "clientMaterialReloadSecs": self.client_material_reload_secs,
            "allowUnauthenticatedClients": self.allow_unauthenticated_clients,
            "upstream": self.upstream.as_str(),
            "allowLegacyTls": self.allow_legacy_tls,
            "allowPlaintextUpstream": self.allow_plaintext_upstream,
            "caFile": self.ca_file.as_ref().map(|path| path.display().to_string()),
            "upstreamSpkiSha256": self.upstream_spki_sha256,
            "requirePqcCert": self.require_pqc_cert,
            "upstreamAuth": self.bearer_token.is_some(),
            "clientAuth": self.client_token.is_some(),
            "maxBodyBytes": self.max_body_bytes,
            "timeoutSecs": self.timeout.as_secs(),
            "rateLimitPerMinute": self.rate_limit_per_minute,
            "rateLimitPerClientPerMinute": self.rate_limit_per_client_per_minute,
            "http2Upstream": self.http2_upstream,
            "auditLog": self.audit_log,
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    listen: Option<String>,
    mtls_listen: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    client_ca: Option<PathBuf>,
    client_crl: Option<PathBuf>,
    client_material_reload_secs: Option<u64>,
    allow_unauthenticated_clients: Option<bool>,
    upstream: Option<String>,
    allow_legacy_tls: Option<bool>,
    allow_plaintext_upstream: Option<bool>,
    ca_file: Option<PathBuf>,
    upstream_spki_sha256: Option<String>,
    require_pqc_cert: Option<bool>,
    max_body_bytes: Option<usize>,
    timeout_secs: Option<u64>,
    rate_limit_per_minute: Option<u32>,
    rate_limit_per_client_per_minute: Option<u32>,
    http2_upstream: Option<bool>,
    audit_log: Option<bool>,
    no_upstream_auth: Option<bool>,
}

fn normalize_spki_pin(value: String) -> Result<String, ConfigError> {
    let normalized = value
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(value.trim())
        .replace(':', "")
        .to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ConfigError::InvalidSpkiPin(value));
    }
    Ok(normalized)
}

fn normalize_token(
    value: Option<String>,
    name: &str,
) -> Result<Option<Zeroizing<String>>, ConfigError> {
    match value {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EmptyToken(name.to_string()));
            }
            if trimmed.contains('\r') || trimmed.contains('\n') {
                return Err(ConfigError::InvalidToken(name.to_string()));
            }
            Ok(Some(Zeroizing::new(trimmed.to_string())))
        }
        None => Ok(None),
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML config error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid listen address {0}: {1}")]
    InvalidListen(String, std::net::AddrParseError),
    #[error("invalid mtls listen address {0}: {1}")]
    InvalidMtlsListen(String, std::net::AddrParseError),
    #[error("--mtls-listen requires both --tls-cert and --tls-key")]
    TlsMaterialIncomplete,
    #[error("TLS material is only valid with --mtls-listen")]
    TlsMaterialWithoutListener,
    #[error("TLS material file does not exist: {0}")]
    MissingTlsMaterial(PathBuf),
    #[error("--client-ca requires --mtls-listen")]
    ClientCaWithoutListener,
    #[error("--client-crl requires --client-ca")]
    ClientCrlWithoutCa,
    #[error("--client-material-reload-secs requires --client-ca")]
    ReloadWithoutClientCa,
    #[error("--allow-unauthenticated-clients requires --client-ca")]
    UnauthenticatedWithoutClientCa,
    #[error("an upstream HTTPS URL is required")]
    MissingUpstream,
    #[error("invalid upstream URL {0}: {1}")]
    InvalidUpstream(String, url::ParseError),
    #[error(
        "upstream must use HTTPS (or a loopback HTTP URL with --allow-plaintext-upstream), got {0}"
    )]
    InsecureUpstream(String),
    #[error("plaintext upstream is only allowed for 127.0.0.1, localhost or ::1")]
    PlaintextUpstreamNotLoopback,
    #[error("SPKI pinning and --require-pqc-cert cannot be combined with a plaintext upstream")]
    PlaintextPolicyConflict,
    #[error("upstream URL must not contain a query or fragment: {0}")]
    UpstreamHasQuery(String),
    #[error("CA file does not exist or is not a file: {0}")]
    MissingCaFile(PathBuf),
    #[error("invalid SPKI pin (expected 64 hex chars, optional sha256: prefix): {0}")]
    InvalidSpkiPin(String),
    #[error("DKG_BEARER_TOKEN is required unless --no-upstream-auth is set")]
    MissingBearerToken,
    #[error("{0} must not be empty")]
    EmptyToken(String),
    #[error("{0} must not contain CR/LF")]
    InvalidToken(String),
    #[error("max_body_bytes must be between 1024 and {MAX_MAX_BODY_BYTES}, got {0}")]
    InvalidLimit(usize),
    #[error("timeout_secs must be between 1 and 600, got {0}")]
    InvalidTimeout(u64),
    #[error("rate_limit_per_minute must be between 0 and 1000000, got {0}")]
    InvalidRateLimit(u32),
}
