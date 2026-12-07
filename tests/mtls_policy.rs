use pqc_tls_proxy::build_state;
use pqc_tls_proxy::config::ProxyConfig;
use pqc_tls_proxy::mtls;
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams,
    CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevocationReason, RevokedCertParams, SanType, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

struct Ca {
    issuer: CertifiedIssuer<'static, KeyPair>,
    cert: CertificateDer<'static>,
    pem: String,
}

fn make_ca() -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key = KeyPair::generate().expect("CA key");
    let issuer = CertifiedIssuer::self_signed(params, key).expect("CA cert");
    let cert = issuer.as_ref().der().clone();
    let pem = issuer.as_ref().pem();
    Ca { issuer, cert, pem }
}

fn issued(
    ca: &Ca,
    usage: ExtendedKeyUsagePurpose,
    server: bool,
    serial: Option<SerialNumber>,
) -> (rcgen::Certificate, KeyPair) {
    let mut params = CertificateParams::new(if server {
        vec!["localhost".to_string()]
    } else {
        Vec::<String>::new()
    })
    .expect("leaf params");
    if server {
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
    params.extended_key_usages = vec![usage];
    params.serial_number = serial;
    let key = KeyPair::generate().expect("leaf key");
    let cert = params.signed_by(&key, &*ca.issuer).expect("leaf cert");
    (cert, key)
}

fn make_crl(ca: &Ca, revoked: &[u64], number: u64) -> String {
    CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 1, 1),
        next_update: date_time_ymd(2030, 1, 1),
        crl_number: SerialNumber::from(number),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|serial| RevokedCertParams {
                serial_number: SerialNumber::from(*serial),
                revocation_time: date_time_ymd(2026, 1, 1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&*ca.issuer)
    .expect("CRL")
    .pem()
    .expect("CRL PEM")
}

fn proxy_config(
    dir: &std::path::Path,
    server_cert: &rcgen::Certificate,
    server_key: &KeyPair,
    ca: &Ca,
    rate_limit_per_client_per_minute: u32,
    client_crl: Option<&std::path::Path>,
) -> ProxyConfig {
    let server_cert_path = dir.join("server.pem");
    let server_key_path = dir.join("server-key.pem");
    let ca_path = dir.join("client-ca.pem");
    std::fs::write(&server_cert_path, server_cert.pem()).expect("server cert");
    std::fs::write(&server_key_path, server_key.serialize_pem()).expect("server key");
    std::fs::write(&ca_path, &ca.pem).expect("client CA");

    ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("listen"),
        mtls_listen: Some("127.0.0.1:0".parse().expect("mtls listen")),
        tls_cert: Some(server_cert_path),
        tls_key: Some(server_key_path),
        client_ca: Some(ca_path),
        client_crl: client_crl.map(std::path::Path::to_path_buf),
        client_material_reload_secs: 0,
        allow_unauthenticated_clients: false,
        upstream: Url::parse("https://127.0.0.1:1").expect("upstream"),
        allow_legacy_tls: false,
        allow_plaintext_upstream: false,
        ca_file: None,
        upstream_spki_sha256: None,
        require_pqc_cert: false,
        bearer_token: Some(Zeroizing::new("test-token".to_string())),
        client_token: None,
        max_body_bytes: 1024 * 1024,
        timeout: Duration::from_secs(5),
        rate_limit_per_minute: 0,
        rate_limit_per_client_per_minute,
        http2_upstream: false,
        audit_log: false,
    }
}

fn client_config(
    ca: &Ca,
    client: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert.clone()).expect("trust CA");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots);
    let mut config = match client {
        Some((cert, key)) => builder
            .with_client_auth_cert(vec![cert], key)
            .expect("client cert"),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

async fn request_path(
    addr: SocketAddr,
    config: Arc<ClientConfig>,
    path: &str,
) -> Result<String, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|error| error.to_string())?;
    let server_name = ServerName::try_from("localhost").expect("server name");
    let mut tls = TlsConnector::from(config)
        .connect(server_name, tcp)
        .await
        .map_err(|error| error.to_string())?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response)
        .await
        .map_err(|error| error.to_string())?;
    Ok(String::from_utf8_lossy(&response).to_string())
}

#[tokio::test]
async fn mtls_accepts_trusted_client_and_rejects_anonymous_client() {
    let dir = tempfile::tempdir().expect("temp dir");
    let ca = make_ca();
    let (server_cert, server_key) = issued(&ca, ExtendedKeyUsagePurpose::ServerAuth, true, None);
    let (client_cert, client_key) = issued(&ca, ExtendedKeyUsagePurpose::ClientAuth, false, None);
    let config = proxy_config(dir.path(), &server_cert, &server_key, &ca, 0, None);

    let state = build_state(config.clone()).await.expect("state");
    let server_config = mtls::build_server_config(&config).expect("mTLS config");
    let listener = TcpListener::bind(config.mtls_listen.unwrap())
        .await
        .expect("bind mTLS");
    let addr = listener.local_addr().expect("mTLS addr");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let _ = mtls::serve(listener, state, server_config, true, shutdown_rx).await;
    });

    let trusted = client_config(
        &ca,
        Some((
            client_cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
        )),
    );
    let response = request_path(addr, trusted, "/health")
        .await
        .expect("trusted client handshake");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\"mtlsClientAuth\":true"), "{response}");

    let anonymous = client_config(&ca, None);
    let result = request_path(addr, anonymous, "/health").await;
    assert!(
        result.is_err(),
        "anonymous client must not get a response: {result:?}"
    );
    handle.abort();
}

#[tokio::test]
async fn mtls_rejects_revoked_client_certificate() {
    let dir = tempfile::tempdir().expect("temp dir");
    let ca = make_ca();
    let (server_cert, server_key) = issued(&ca, ExtendedKeyUsagePurpose::ServerAuth, true, None);
    let (client_cert, client_key) = issued(
        &ca,
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
        Some(SerialNumber::from(42u64)),
    );
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 1, 1),
        next_update: date_time_ymd(2030, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(42u64),
            revocation_time: date_time_ymd(2026, 1, 1),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&*ca.issuer)
    .expect("CRL");
    let crl_path = dir.path().join("client.crl.pem");
    std::fs::write(&crl_path, crl.pem().expect("CRL PEM")).expect("write CRL");
    let config = proxy_config(
        dir.path(),
        &server_cert,
        &server_key,
        &ca,
        0,
        Some(&crl_path),
    );

    let state = build_state(config.clone()).await.expect("state");
    let server_config = mtls::build_server_config(&config).expect("mTLS config");
    let listener = TcpListener::bind(config.mtls_listen.unwrap())
        .await
        .expect("bind mTLS");
    let addr = listener.local_addr().expect("mTLS addr");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let _ = mtls::serve(listener, state, server_config, true, shutdown_rx).await;
    });
    let client = client_config(
        &ca,
        Some((
            client_cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
        )),
    );
    let result = request_path(addr, client, "/health").await;
    assert!(
        result.is_err(),
        "revoked client certificate must be rejected: {result:?}"
    );
    handle.abort();
}

#[tokio::test]
async fn mtls_reloads_crl_without_restart() {
    let dir = tempfile::tempdir().expect("temp dir");
    let ca = make_ca();
    let (server_cert, server_key) = issued(&ca, ExtendedKeyUsagePurpose::ServerAuth, true, None);
    let (client_a_cert, client_a_key) = issued(
        &ca,
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
        Some(SerialNumber::from(42u64)),
    );
    let (client_b_cert, client_b_key) = issued(
        &ca,
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
        Some(SerialNumber::from(43u64)),
    );

    let crl_path = dir.path().join("client.crl.pem");
    std::fs::write(&crl_path, make_crl(&ca, &[], 1)).expect("initial CRL");
    let mut config = proxy_config(
        dir.path(),
        &server_cert,
        &server_key,
        &ca,
        0,
        Some(&crl_path),
    );
    config.client_material_reload_secs = 1;

    let state = build_state(config.clone()).await.expect("state");
    let server_config = mtls::build_server_config(&config).expect("mTLS config");
    let listener = TcpListener::bind(config.mtls_listen.unwrap())
        .await
        .expect("bind mTLS");
    let addr = listener.local_addr().expect("mTLS addr");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let _ = mtls::serve(listener, state, server_config, true, shutdown_rx).await;
    });

    let client_a = client_config(
        &ca,
        Some((
            client_a_cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_a_key.serialize_der())),
        )),
    );
    let client_b = client_config(
        &ca,
        Some((
            client_b_cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_b_key.serialize_der())),
        )),
    );

    let first = request_path(addr, client_a.clone(), "/health")
        .await
        .expect("client A before revocation");
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert!(
        first.contains("\"mtlsClientMaterialReloadSecs\":1"),
        "{first}"
    );
    let second = request_path(addr, client_b.clone(), "/health")
        .await
        .expect("client B before revocation");
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");

    std::fs::write(&crl_path, make_crl(&ca, &[42], 2)).expect("revoking CRL");
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let denied = request_path(addr, client_a, "/health").await;
    assert!(
        denied.is_err(),
        "revoked client must be rejected after hot reload: {denied:?}"
    );
    let allowed = request_path(addr, client_b, "/health")
        .await
        .expect("valid client after CRL reload");
    assert!(allowed.starts_with("HTTP/1.1 200"), "{allowed}");
    handle.abort();
}

#[tokio::test]
async fn per_client_mtls_budget_is_keyed_by_certificate() {
    let dir = tempfile::tempdir().expect("temp dir");
    let ca = make_ca();
    let (server_cert, server_key) = issued(&ca, ExtendedKeyUsagePurpose::ServerAuth, true, None);
    let (client_a_cert, client_a_key) =
        issued(&ca, ExtendedKeyUsagePurpose::ClientAuth, false, None);
    let (client_b_cert, client_b_key) =
        issued(&ca, ExtendedKeyUsagePurpose::ClientAuth, false, None);
    let config = proxy_config(dir.path(), &server_cert, &server_key, &ca, 2, None);

    let state = build_state(config.clone()).await.expect("state");
    let server_config = mtls::build_server_config(&config).expect("mTLS config");
    let listener = TcpListener::bind(config.mtls_listen.unwrap())
        .await
        .expect("bind mTLS");
    let addr = listener.local_addr().expect("mTLS addr");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let _ = mtls::serve(listener, state, server_config, true, shutdown_rx).await;
    });

    let client_a = client_config(
        &ca,
        Some((
            client_a_cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_a_key.serialize_der())),
        )),
    );
    let first = request_path(addr, client_a.clone(), "/api/status")
        .await
        .expect("client A first");
    assert!(!first.starts_with("HTTP/1.1 429"), "{first}");
    let second = request_path(addr, client_a.clone(), "/api/status")
        .await
        .expect("client A second");
    assert!(!second.starts_with("HTTP/1.1 429"), "{second}");
    let limited = request_path(addr, client_a, "/api/status")
        .await
        .expect("client A third handshake");
    assert!(limited.starts_with("HTTP/1.1 429"), "{limited}");
    assert!(limited.contains("CLIENT_RATE_LIMITED"), "{limited}");

    let client_b = client_config(
        &ca,
        Some((
            client_b_cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_b_key.serialize_der())),
        )),
    );
    let response_b = request_path(addr, client_b, "/api/status")
        .await
        .expect("client B first");
    assert!(
        !response_b.starts_with("HTTP/1.1 429"),
        "client B must have its own bucket: {response_b}"
    );
    handle.abort();
}
