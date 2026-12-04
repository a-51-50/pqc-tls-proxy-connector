//! Optional HTTPS/mTLS listener.
//!
//! The listener is deliberately separate from the upstream client: it protects
//! the local agent-to-proxy hop, while `upstream.rs` protects the proxy-to-DKG
//! hop. Client certificates are verified against an operator-supplied CA and
//! each connection gets a stable fingerprint identity for per-client limits.

use crate::config::ProxyConfig;
use crate::error::ProxyError;
use crate::proxy::{router, AppState};
use axum::body::Body;
use http::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{debug, info};

#[derive(Clone, Debug)]
pub struct ClientIdentity {
    /// SHA-256 of the client leaf certificate DER, if one was presented.
    pub fingerprint: Option<String>,
    pub peer_ip: IpAddr,
}

impl ClientIdentity {
    pub fn rate_key(&self) -> String {
        match &self.fingerprint {
            Some(fingerprint) => format!("cert:{fingerprint}"),
            None => format!("ip:{}", self.peer_ip),
        }
    }

    pub fn anonymous(peer_ip: IpAddr) -> Self {
        Self {
            fingerprint: None,
            peer_ip,
        }
    }

    pub fn unknown() -> Self {
        Self::anonymous(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }
}

pub fn build_server_config(config: &ProxyConfig) -> Result<Arc<ServerConfig>, ProxyError> {
    let tls_cert = config
        .tls_cert
        .as_ref()
        .ok_or_else(|| ProxyError::Config("mTLS listener requires --tls-cert".to_string()))?;
    let tls_key = config
        .tls_key
        .as_ref()
        .ok_or_else(|| ProxyError::Config("mTLS listener requires --tls-key".to_string()))?;
    let certificates = load_certificates(tls_cert)?;
    let key = load_private_key(tls_key)?;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if config.allow_legacy_tls {
        vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1]
    } else {
        vec![X25519MLKEM768]
    };
    let builder = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| ProxyError::Config(format!("mTLS TLS 1.3 config: {error}")))?;

    let mut server = if let Some(client_ca) = &config.client_ca {
        let mut roots = RootCertStore::empty();
        for certificate in load_certificates(client_ca)? {
            roots.add(certificate).map_err(|error| {
                ProxyError::Config(format!("invalid mTLS client CA certificate: {error}"))
            })?;
        }
        if roots.is_empty() {
            return Err(ProxyError::Config(
                "mTLS client CA bundle contains no certificates".to_string(),
            ));
        }
        let mut verifier_builder = WebPkiClientVerifier::builder(Arc::new(roots));
        if let Some(crl_path) = &config.client_crl {
            let crls = load_crls(crl_path)?;
            verifier_builder = verifier_builder.with_crls(crls);
        }
        let verifier = if config.allow_unauthenticated_clients {
            verifier_builder.allow_unauthenticated().build()
        } else {
            verifier_builder.build()
        }
        .map_err(|error| ProxyError::Config(format!("mTLS client verifier: {error}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certificates, key)
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certificates, key)
    }
    .map_err(|error| ProxyError::Config(format!("mTLS server certificate: {error}")))?;

    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Do not resume mTLS sessions: every connection must present and verify a
    // client certificate so the per-client identity cannot be inherited.
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(server))
}

/// Accepts TLS/mTLS connections until the listener is dropped. Each connection
/// carries a `ClientIdentity` extension into the axum router.
pub async fn serve(
    listener: TcpListener,
    state: Arc<AppState>,
    server_config: Arc<ServerConfig>,
    client_auth_required: bool,
) -> Result<(), ProxyError> {
    let acceptor = TlsAcceptor::from(server_config);
    info!(
        listen = %listener.local_addr().map_err(ProxyError::Io)?,
        client_auth_required,
        "mTLS listener started"
    );
    loop {
        let (tcp, peer) = listener.accept().await.map_err(ProxyError::Io)?;
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let tls = match acceptor.accept(tcp).await {
                Ok(tls) => tls,
                Err(error) => {
                    debug!(%error, peer = %peer, "mTLS handshake failed");
                    return;
                }
            };
            if client_auth_required
                && tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .map(|certificates| certificates.is_empty())
                    .unwrap_or(true)
            {
                debug!(peer = %peer, "mTLS connection without a client certificate");
                return;
            }
            let fingerprint = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .map(|certificate| hex::encode(Sha256::digest(certificate.as_ref())));
            let identity = ClientIdentity {
                fingerprint,
                peer_ip: peer.ip(),
            };
            let router = router(state);
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let mut request = request.map(Body::new);
                request.extensions_mut().insert(identity.clone());
                let mut router = router.clone();
                async move { router.call(request).await.map_err(|error| match error {}) }
            });
            if let Err(error) = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await
            {
                debug!(%error, peer = %peer, "mTLS connection closed");
            }
        });
    }
}

fn load_certificates(path: &std::path::Path) -> Result<Vec<CertificateDer<'static>>, ProxyError> {
    let mut reader = BufReader::new(File::open(path)?);
    let certificates = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| ProxyError::Config(format!("{}: {error}", path.display())))?;
    if certificates.is_empty() {
        return Err(ProxyError::Config(format!(
            "{} contains no certificates",
            path.display()
        )));
    }
    Ok(certificates)
}

fn load_crls(
    path: &std::path::Path,
) -> Result<Vec<CertificateRevocationListDer<'static>>, ProxyError> {
    let mut reader = BufReader::new(File::open(path)?);
    let crls = rustls_pemfile::crls(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| ProxyError::Config(format!("{}: {error}", path.display())))?;
    if crls.is_empty() {
        return Err(ProxyError::Config(format!(
            "{} contains no CRLs",
            path.display()
        )));
    }
    Ok(crls)
}

fn load_private_key(path: &std::path::Path) -> Result<PrivateKeyDer<'static>, ProxyError> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|error| ProxyError::Config(format!("{}: {error}", path.display())))?
        .ok_or_else(|| ProxyError::Config(format!("{} contains no private key", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_keys_separate_certificates_and_addresses() {
        let a = ClientIdentity {
            fingerprint: Some("aa".to_string()),
            peer_ip: "127.0.0.1".parse().unwrap(),
        };
        let b = ClientIdentity {
            fingerprint: Some("bb".to_string()),
            peer_ip: "127.0.0.1".parse().unwrap(),
        };
        let c = ClientIdentity {
            fingerprint: None,
            peer_ip: "127.0.0.2".parse().unwrap(),
        };
        assert_eq!(a.rate_key(), "cert:aa");
        assert_ne!(a.rate_key(), b.rate_key());
        assert_eq!(c.rate_key(), "ip:127.0.0.2");
    }
}
