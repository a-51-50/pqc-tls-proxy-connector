use crate::config::ProxyConfig;
use crate::error::ProxyError;
use http::Uri;
use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

pub const PQC_GROUP: &str = "X25519MLKEM768";

#[derive(Debug, Clone)]
pub struct UpstreamTarget {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub base_path: String,
}

impl UpstreamTarget {
    pub fn from_url(url: &Url) -> Result<Self, ProxyError> {
        if url.scheme() != "https" && url.scheme() != "http" {
            return Err(ProxyError::Config(
                "upstream must use http:// or https://".to_string(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ProxyError::Config(
                "upstream URL must not contain credentials".to_string(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| ProxyError::Config("upstream URL has no host".to_string()))?
            .to_string();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| ProxyError::Config("upstream URL has no port".to_string()))?;
        let authority_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let authority =
            if (url.scheme() == "https" && port == 443) || (url.scheme() == "http" && port == 80) {
                authority_host
            } else {
                format!("{authority_host}:{port}")
            };
        let base_path = url.path().trim_end_matches('/').to_string();
        Ok(Self {
            host,
            port,
            authority,
            base_path,
        })
    }

    pub fn request_uri(&self, path_and_query: &str) -> Result<Uri, ProxyError> {
        if !path_and_query.starts_with('/') {
            return Err(ProxyError::BadRequest(
                "request target must be an origin-form path".to_string(),
            ));
        }
        let full = format!("{}{}", self.base_path, path_and_query);
        Uri::try_from(full)
            .map_err(|error| ProxyError::BadRequest(format!("invalid upstream URI: {error}")))
    }
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub struct UpstreamConnection {
    pub stream: Box<dyn AsyncStream>,
    pub group: String,
    pub plaintext: bool,
    pub http2: bool,
}

/// Builds a rustls client that offers only TLS 1.3 and, in strict mode, only
/// X25519MLKEM768. This is deliberately stronger than "prefer PQ": a server
/// that cannot negotiate the hybrid group fails the handshake instead of
/// silently falling back to X25519.
pub fn build_client_config(config: &ProxyConfig) -> Result<Arc<ClientConfig>, ProxyError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(ca_file) = &config.ca_file {
        let mut reader = std::io::BufReader::new(std::fs::File::open(ca_file)?);
        let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
        if certs.is_empty() {
            return Err(ProxyError::Config(format!(
                "CA file {} contains no certificates",
                ca_file.display()
            )));
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|error| ProxyError::Config(format!("invalid CA certificate: {error}")))?;
        }
    }

    if roots.is_empty() {
        return Err(ProxyError::Config(
            "no trust roots are configured".to_string(),
        ));
    }

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if config.allow_legacy_tls {
        vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1]
    } else {
        vec![X25519MLKEM768]
    };

    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| ProxyError::Config(format!("TLS 1.3 config: {error}")))?;
    let mut client = builder.with_root_certificates(roots).with_no_client_auth();
    client.resumption = Resumption::disabled();
    client.enable_early_data = false;
    client.alpn_protocols = if config.http2_upstream {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(Arc::new(client))
}

pub async fn connect_upstream(
    config: &ProxyConfig,
    client_config: Arc<ClientConfig>,
    target: &UpstreamTarget,
) -> Result<UpstreamConnection, ProxyError> {
    let address_host = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let address = format!("{}:{}", address_host, target.port);
    let tcp = timeout(config.timeout, TcpStream::connect(&address))
        .await
        .map_err(|_| ProxyError::Timeout)?
        .map_err(ProxyError::Io)?;
    let _ = tcp.set_nodelay(true);

    if config.upstream.scheme() == "http" {
        if !config.allow_plaintext_upstream {
            return Err(ProxyError::Config(
                "plaintext upstream is not enabled".to_string(),
            ));
        }
        return Ok(UpstreamConnection {
            stream: Box::new(tcp),
            group: "PLAINTEXT_DEV".to_string(),
            plaintext: true,
            http2: false,
        });
    }

    let server_name = ServerName::try_from(target.host.clone())
        .map_err(|error| ProxyError::Config(format!("invalid upstream server name: {error}")))?;
    let tls = timeout(
        config.timeout,
        TlsConnector::from(client_config).connect(server_name, tcp),
    )
    .await
    .map_err(|_| ProxyError::Timeout)?
    .map_err(|error| {
        let rustls_error = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>());
        if matches!(rustls_error, Some(rustls::Error::InvalidCertificate(_))) {
            return ProxyError::CertificateInvalid(
                rustls_error
                    .map(ToString::to_string)
                    .unwrap_or_else(|| error.to_string()),
            );
        }
        if config.allow_legacy_tls {
            ProxyError::TlsHandshake(error.to_string())
        } else {
            ProxyError::PqcRequired(format!("strict hybrid TLS handshake failed: {error}"))
        }
    })?;

    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()))
        .ok_or_else(|| ProxyError::PqcRequired("no negotiated key exchange group".to_string()))?;
    let http2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

    if !config.allow_legacy_tls && group != PQC_GROUP {
        return Err(ProxyError::PqcRequired(group));
    }

    if let Some(expected_pin) = &config.upstream_spki_sha256 {
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .ok_or_else(|| {
                ProxyError::CertPinMismatch(
                    "upstream did not present a leaf certificate".to_string(),
                )
            })?;
        let actual_pin = spki_sha256(leaf.as_ref())?;
        if !actual_pin.eq_ignore_ascii_case(expected_pin) {
            return Err(ProxyError::CertPinMismatch(format!(
                "expected {expected_pin}, got {actual_pin}"
            )));
        }
    }

    if config.require_pqc_cert {
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .ok_or_else(|| {
                ProxyError::PqcCertRequired(
                    "upstream did not present a leaf certificate".to_string(),
                )
            })?;
        let (signature_algorithm, public_key_algorithm) = certificate_algorithms(leaf.as_ref())?;
        if !is_ml_dsa_oid(&signature_algorithm) || !is_ml_dsa_oid(&public_key_algorithm) {
            return Err(ProxyError::PqcCertRequired(format!(
                "signature={signature_algorithm}, publicKey={public_key_algorithm}"
            )));
        }
    }

    Ok(UpstreamConnection {
        stream: Box::new(tls),
        group,
        plaintext: false,
        http2,
    })
}

fn certificate_algorithms(certificate_der: &[u8]) -> Result<(String, String), ProxyError> {
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate_der)
        .map_err(|error| ProxyError::TlsHandshake(format!("leaf certificate parse: {error}")))?;
    Ok((
        // Use the outer certificate signature algorithm. The inner TBS field
        // is redundant and a mismatch must not satisfy the PQC policy.
        certificate.signature_algorithm.algorithm.to_id_string(),
        certificate
            .tbs_certificate
            .subject_pki
            .algorithm
            .algorithm
            .to_id_string(),
    ))
}

pub fn is_ml_dsa_oid(oid: &str) -> bool {
    matches!(
        oid,
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19"
    )
}

fn spki_sha256(certificate_der: &[u8]) -> Result<String, ProxyError> {
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate_der)
        .map_err(|error| ProxyError::TlsHandshake(format!("leaf certificate parse: {error}")))?;
    Ok(hex::encode(Sha256::digest(
        certificate.tbs_certificate.subject_pki.raw,
    )))
}

pub fn strict_kx_group_names() -> Vec<&'static str> {
    vec![PQC_GROUP]
}

pub fn legacy_kx_group_names() -> Vec<&'static str> {
    vec![PQC_GROUP, "X25519", "secp256r1", "secp384r1"]
}

#[cfg(test)]
mod tests {
    use super::is_ml_dsa_oid;

    #[test]
    fn recognizes_ml_dsa_oids() {
        assert!(is_ml_dsa_oid("2.16.840.1.101.3.4.3.17"));
        assert!(is_ml_dsa_oid("2.16.840.1.101.3.4.3.18"));
        assert!(is_ml_dsa_oid("2.16.840.1.101.3.4.3.19"));
        assert!(!is_ml_dsa_oid("1.2.840.10045.4.3.2"));
        assert!(!is_ml_dsa_oid("1.3.101.112"));
    }
}
