use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pqc_tls_proxy::config::ProxyConfig;
use pqc_tls_proxy::{build_state, router};
use rcgen::SanType;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use url::Url;
use zeroize::Zeroizing;

struct Upstream {
    addr: SocketAddr,
    ca_pem: String,
    spki_sha256: String,
    _handle: JoinHandle<()>,
}

fn make_cert() -> (
    CertificateDer<'static>,
    PrivatePkcs8KeyDer<'static>,
    String,
    String,
) {
    make_cert_for(None)
}

fn make_mldsa_cert() -> (
    CertificateDer<'static>,
    PrivatePkcs8KeyDer<'static>,
    String,
    String,
) {
    make_cert_for(Some(&rcgen::PKCS_ML_DSA_65))
}

fn make_cert_for(
    algorithm: Option<&'static rcgen::SignatureAlgorithm>,
) -> (
    CertificateDer<'static>,
    PrivatePkcs8KeyDer<'static>,
    String,
    String,
) {
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let key_pair = match algorithm {
        Some(algorithm) => rcgen::KeyPair::generate_for(algorithm),
        None => rcgen::KeyPair::generate(),
    }
    .expect("key pair");
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let ca_pem = cert.pem();
    let cert_der = cert.der().clone();
    let (_, parsed) =
        x509_parser::parse_x509_certificate(cert_der.as_ref()).expect("parse test cert");
    let spki_sha256 = hex::encode(Sha256::digest(parsed.tbs_certificate.subject_pki.raw));
    let key_der = PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    (cert_der, key_der, ca_pem, spki_sha256)
}

fn server_config(
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    hybrid_only: bool,
) -> Arc<ServerConfig> {
    server_config_alpn(cert, key, hybrid_only, vec![b"http/1.1".to_vec()])
}

fn server_config_alpn(
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    hybrid_only: bool,
    alpn: Vec<Vec<u8>>,
) -> Arc<ServerConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if hybrid_only {
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]
    } else {
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519]
    };
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .expect("server cert");
    config.alpn_protocols = alpn;
    Arc::new(config)
}

async fn start_upstream(hybrid_only: bool, require_auth: bool) -> Upstream {
    start_upstream_with_cert(make_cert(), hybrid_only, require_auth).await
}

async fn start_upstream_mldsa(require_auth: bool) -> Upstream {
    start_upstream_with_cert(make_mldsa_cert(), true, require_auth).await
}

async fn start_upstream_with_cert(
    material: (
        CertificateDer<'static>,
        PrivatePkcs8KeyDer<'static>,
        String,
        String,
    ),
    hybrid_only: bool,
    require_auth: bool,
) -> Upstream {
    let (cert, key, ca_pem, spki_sha256) = material;
    let acceptor = TlsAcceptor::from(server_config(cert, key, hybrid_only));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request: hyper::Request<Incoming>| async move {
                    if require_auth {
                        let auth = request
                            .headers()
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bearer test-token" {
                            return Ok::<_, Infallible>(
                                hyper::Response::builder()
                                    .status(401)
                                    .body(Full::new(Bytes::from("bad auth")))
                                    .expect("401"),
                            );
                        }
                    }
                    let method = request.method().to_string();
                    let path = request.uri().path().to_string();
                    let body = request
                        .into_body()
                        .collect()
                        .await
                        .map(|collected| collected.to_bytes())
                        .unwrap_or_default();
                    if path.contains("/conflict") {
                        return Ok::<_, Infallible>(
                            hyper::Response::builder()
                                .status(409)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(r#"{"code":"PUBLISH_INTENT_STALE"}"#)))
                                .expect("409"),
                        );
                    }
                    if path.contains("/publish-async") {
                        return Ok::<_, Infallible>(
                            hyper::Response::builder()
                                .status(202)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(
                                    r#"{"jobId":"job-1","status":"queued"}"#,
                                )))
                                .expect("202"),
                        );
                    }
                    if path.contains("/publisher/job") {
                        return Ok::<_, Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(
                                    r#"{"job":{"status":"finalized","txHash":"0xabc"}}"#,
                                )))
                                .expect("job"),
                        );
                    }
                    if path.contains("/oversized-response") {
                        return Ok::<_, Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from(vec![b'x'; 4096])))
                                .expect("oversized"),
                        );
                    }
                    let response = format!("upstream:{}:{}:{}", method, path, body.len());
                    Ok::<_, Infallible>(
                        hyper::Response::builder()
                            .status(200)
                            .header("content-type", "text/plain")
                            .body(Full::new(Bytes::from(response)))
                            .expect("200"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    Upstream {
        addr,
        ca_pem,
        spki_sha256,
        _handle: handle,
    }
}

async fn start_upstream_http2(require_auth: bool) -> Upstream {
    let (cert, key, ca_pem, spki_sha256) = make_cert();
    let acceptor = TlsAcceptor::from(server_config_alpn(cert, key, true, vec![b"h2".to_vec()]));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind h2 upstream");
    let addr = listener.local_addr().expect("h2 upstream addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request: hyper::Request<Incoming>| async move {
                    if require_auth {
                        let auth = request
                            .headers()
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bearer test-token" {
                            return Ok::<_, Infallible>(
                                hyper::Response::builder()
                                    .status(401)
                                    .body(Full::new(Bytes::from("bad auth")))
                                    .expect("401"),
                            );
                        }
                    }
                    let method = request.method().to_string();
                    let path = request.uri().path().to_string();
                    let body = request
                        .into_body()
                        .collect()
                        .await
                        .map(|collected| collected.to_bytes())
                        .unwrap_or_default();
                    let response = format!("h2-upstream:{}:{}:{}", method, path, body.len());
                    Ok::<_, Infallible>(
                        hyper::Response::builder()
                            .status(200)
                            .header("content-type", "text/plain")
                            .body(Full::new(Bytes::from(response)))
                            .expect("200"),
                    )
                });
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
            });
        }
    });
    Upstream {
        addr,
        ca_pem,
        spki_sha256,
        _handle: handle,
    }
}

async fn start_plain_upstream() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain upstream");
    let addr = listener.local_addr().expect("plain upstream addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|request: hyper::Request<Incoming>| async move {
                    if request.uri().path().contains("/stream") {
                        return Ok::<_, Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from("data: one\n\ndata: two\n\n")))
                                .expect("sse response"),
                        );
                    }
                    Ok::<_, Infallible>(
                        hyper::Response::builder()
                            .status(200)
                            .body(Full::new(Bytes::from("plain-upstream")))
                            .expect("plain response"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    (addr, handle)
}

async fn start_proxy_plain(
    upstream: SocketAddr,
    bearer_token: Option<&str>,
) -> (SocketAddr, TempDir, JoinHandle<()>) {
    start_proxy_plain_with_rate(upstream, bearer_token, 0).await
}

async fn start_proxy_plain_with_rate(
    upstream: SocketAddr,
    bearer_token: Option<&str>,
    rate_limit_per_minute: u32,
) -> (SocketAddr, TempDir, JoinHandle<()>) {
    start_proxy_plain_with_rates(
        upstream,
        bearer_token,
        rate_limit_per_minute,
        0,
        1024 * 1024,
    )
    .await
}

async fn start_proxy_plain_with_rates(
    upstream: SocketAddr,
    bearer_token: Option<&str>,
    rate_limit_per_minute: u32,
    rate_limit_per_client_per_minute: u32,
    max_body_bytes: usize,
) -> (SocketAddr, TempDir, JoinHandle<()>) {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("listen"),
        mtls_listen: None,
        tls_cert: None,
        tls_key: None,
        client_ca: None,
        client_crl: None,
        client_material_reload_secs: 0,
        allow_unauthenticated_clients: false,
        upstream: Url::parse(&format!("http://127.0.0.1:{}", upstream.port()))
            .expect("upstream URL"),
        allow_legacy_tls: false,
        allow_plaintext_upstream: true,
        ca_file: None,
        upstream_spki_sha256: None,
        require_pqc_cert: false,
        bearer_token: bearer_token.map(|token| Zeroizing::new(token.to_string())),
        client_token: None,
        max_body_bytes,
        timeout: Duration::from_secs(5),
        rate_limit_per_minute,
        rate_limit_per_client_per_minute,
        http2_upstream: false,
        audit_log: false,
    };
    let state = build_state(config).await.expect("state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = listener.local_addr().expect("proxy addr");
    let app = router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (addr, dir, handle)
}

async fn start_proxy_plain_with_limit(
    upstream: SocketAddr,
    bearer_token: Option<&str>,
    max_body_bytes: usize,
) -> (SocketAddr, TempDir, JoinHandle<()>) {
    start_proxy_plain_with_rates(upstream, bearer_token, 0, 0, max_body_bytes).await
}

async fn start_proxy(
    upstream: &Upstream,
    allow_legacy_tls: bool,
    bearer_token: Option<&str>,
    client_token: Option<&str>,
    max_body_bytes: usize,
    spki_pin: Option<&str>,
) -> (SocketAddr, TempDir, JoinHandle<()>) {
    start_proxy_with_policy(
        upstream,
        allow_legacy_tls,
        bearer_token,
        client_token,
        max_body_bytes,
        spki_pin,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn start_proxy_with_policy(
    upstream: &Upstream,
    allow_legacy_tls: bool,
    bearer_token: Option<&str>,
    client_token: Option<&str>,
    max_body_bytes: usize,
    spki_pin: Option<&str>,
    require_pqc_cert: bool,
) -> (SocketAddr, TempDir, JoinHandle<()>) {
    let dir = tempfile::tempdir().expect("temp dir");
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, &upstream.ca_pem).expect("write CA");
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("listen"),
        mtls_listen: None,
        tls_cert: None,
        tls_key: None,
        client_ca: None,
        client_crl: None,
        client_material_reload_secs: 0,
        allow_unauthenticated_clients: false,
        upstream: Url::parse(&format!("https://127.0.0.1:{}", upstream.addr.port()))
            .expect("upstream URL"),
        allow_legacy_tls,
        allow_plaintext_upstream: false,
        ca_file: Some(ca_file),
        upstream_spki_sha256: spki_pin.map(|pin| pin.to_string()),
        require_pqc_cert,
        bearer_token: bearer_token.map(|token| Zeroizing::new(token.to_string())),
        client_token: client_token.map(|token| Zeroizing::new(token.to_string())),
        max_body_bytes,
        timeout: Duration::from_secs(5),
        rate_limit_per_minute: 0,
        rate_limit_per_client_per_minute: 0,
        http2_upstream: false,
        audit_log: false,
    };
    let state = build_state(config).await.expect("state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = listener.local_addr().expect("proxy addr");
    let app = router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (addr, dir, handle)
}

async fn start_proxy_with_foreign_ca(upstream: &Upstream) -> (SocketAddr, TempDir, JoinHandle<()>) {
    let dir = tempfile::tempdir().expect("temp dir");
    let ca_file = dir.path().join("foreign-ca.pem");
    let (_, _, foreign_ca_pem, _) = make_cert();
    std::fs::write(&ca_file, foreign_ca_pem).expect("write foreign CA");
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("listen"),
        mtls_listen: None,
        tls_cert: None,
        tls_key: None,
        client_ca: None,
        client_crl: None,
        client_material_reload_secs: 0,
        allow_unauthenticated_clients: false,
        upstream: Url::parse(&format!("https://127.0.0.1:{}", upstream.addr.port()))
            .expect("upstream URL"),
        allow_legacy_tls: false,
        allow_plaintext_upstream: false,
        ca_file: Some(ca_file),
        upstream_spki_sha256: None,
        require_pqc_cert: false,
        bearer_token: Some(Zeroizing::new("test-token".to_string())),
        client_token: None,
        max_body_bytes: 1024 * 1024,
        timeout: Duration::from_secs(5),
        rate_limit_per_minute: 0,
        rate_limit_per_client_per_minute: 0,
        http2_upstream: false,
        audit_log: false,
    };
    let state = build_state(config).await.expect("state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = listener.local_addr().expect("proxy addr");
    let app = router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (addr, dir, handle)
}

async fn start_proxy_http2(upstream: &Upstream) -> (SocketAddr, TempDir, JoinHandle<()>) {
    let dir = tempfile::tempdir().expect("temp dir");
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, &upstream.ca_pem).expect("write CA");
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("listen"),
        mtls_listen: None,
        tls_cert: None,
        tls_key: None,
        client_ca: None,
        client_crl: None,
        client_material_reload_secs: 0,
        allow_unauthenticated_clients: false,
        upstream: Url::parse(&format!("https://127.0.0.1:{}", upstream.addr.port()))
            .expect("upstream URL"),
        allow_legacy_tls: false,
        allow_plaintext_upstream: false,
        ca_file: Some(ca_file),
        upstream_spki_sha256: None,
        require_pqc_cert: false,
        bearer_token: Some(Zeroizing::new("test-token".to_string())),
        client_token: None,
        max_body_bytes: 1024 * 1024,
        timeout: Duration::from_secs(5),
        rate_limit_per_minute: 0,
        rate_limit_per_client_per_minute: 0,
        http2_upstream: true,
        audit_log: false,
    };
    let state = build_state(config).await.expect("state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = listener.local_addr().expect("proxy addr");
    let app = router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (addr, dir, handle)
}

async fn raw_request(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("read response");
    String::from_utf8_lossy(&response).to_string()
}

fn header(response: &str, name: &str) -> Option<String> {
    response.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.eq_ignore_ascii_case(name) {
            Some(value.trim().to_string())
        } else {
            None
        }
    })
}

async fn read_until(stream: &mut TcpStream, pattern: &[u8], deadline: Duration) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 1024];
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        let remaining = end.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(read)) => {
                received.extend_from_slice(&buffer[..read]);
                if received
                    .windows(pattern.len())
                    .any(|window| window == pattern)
                {
                    break;
                }
            }
            Ok(Err(error)) => panic!("stream read failed: {error}"),
        }
    }
    received
}

async fn write_chunk(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    stream
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

async fn start_slow_sse_upstream() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow SSE upstream");
    let addr = listener.local_addr().expect("slow SSE addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await?;
                write_chunk(&mut stream, b"data: one\n\n").await?;
                tokio::time::sleep(Duration::from_millis(800)).await;
                write_chunk(&mut stream, b"data: two\n\n").await?;
                stream.write_all(b"0\r\n\r\n").await?;
                stream.flush().await?;
                Ok::<_, std::io::Error>(())
            });
        }
    });
    (addr, handle)
}

async fn start_large_sse_upstream(
    total_bytes: usize,
) -> (SocketAddr, JoinHandle<()>, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind large SSE upstream");
    let addr = listener.local_addr().expect("large SSE addr");
    let written = Arc::new(AtomicU64::new(0));
    let written_for_task = written.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let written = written_for_task.clone();
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request).await;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await?;
                let payload = vec![b'x'; 64 * 1024];
                let mut sent = 0usize;
                while sent < total_bytes {
                    let take = (total_bytes - sent).min(payload.len());
                    stream.write_all(format!("{take:x}\r\n").as_bytes()).await?;
                    stream.write_all(&payload[..take]).await?;
                    stream.write_all(b"\r\n").await?;
                    stream.flush().await?;
                    sent += take;
                    written.fetch_add(take as u64, Ordering::Relaxed);
                }
                stream.write_all(b"0\r\n\r\n").await?;
                stream.flush().await?;
                Ok::<_, std::io::Error>(())
            });
        }
    });
    (addr, handle, written)
}

#[tokio::test]
async fn strict_mode_forwards_over_hybrid_and_injects_auth() {
    let upstream = start_upstream(true, true).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer attacker\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains("upstream:GET:/api/status:0"),
        "{response}"
    );
    assert_eq!(
        header(&response, "x-pqc-transport").as_deref(),
        Some("X25519MLKEM768")
    );
    assert!(header(&response, "x-pqc-auth").is_some());
}

#[tokio::test]
async fn http2_upstream_is_negotiated_and_reported() {
    let upstream = start_upstream_http2(true).await;
    let (proxy, _dir, _handle) = start_proxy_http2(&upstream).await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains("h2-upstream:GET:/api/status:0"),
        "{response}"
    );
    assert_eq!(
        header(&response, "x-pqc-http").as_deref(),
        Some("h2"),
        "{response}"
    );
    assert_eq!(
        header(&response, "x-pqc-transport").as_deref(),
        Some("X25519MLKEM768")
    );
    let health = raw_request(
        proxy,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(health.contains("\"http2Upstream\":true"), "{health}");
}

#[tokio::test]
async fn post_body_is_forwarded_to_dkg_lifecycle_route() {
    let upstream = start_upstream(true, true).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
    )
    .await;
    let body = r#"{"contextGraphId":"cg:evidence","name":"pack-001"}"#;
    let request = format!(
        "POST /api/knowledge-assets HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let response = raw_request(proxy, &request).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains(&format!(
            "upstream:POST:/api/knowledge-assets:{}",
            body.len()
        )),
        "{response}"
    );
}

#[tokio::test]
async fn upstream_409_status_and_body_are_preserved() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /api/conflict HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 409"), "{response}");
    assert!(response.contains("PUBLISH_INTENT_STALE"), "{response}");
}

#[tokio::test]
async fn dkg_async_publish_and_job_status_round_trip() {
    let upstream = start_upstream(true, true).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
    )
    .await;
    let submit = raw_request(
        proxy,
        "POST /api/knowledge-assets/test/vm/publish-async HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(submit.starts_with("HTTP/1.1 202"), "{submit}");
    assert!(submit.contains("job-1"), "{submit}");

    let job = raw_request(
        proxy,
        "GET /api/publisher/job?id=job-1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(job.starts_with("HTTP/1.1 200"), "{job}");
    assert!(job.contains("finalized"), "{job}");
    assert!(job.contains("0xabc"), "{job}");
}

#[tokio::test]
async fn untrusted_upstream_certificate_maps_to_cert_error() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) = start_proxy_with_foreign_ca(&upstream).await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(response.contains("UPSTREAM_CERT_INVALID"), "{response}");
    assert!(
        !response.contains("PQC_HANDSHAKE_REQUIRED"),
        "certificate failure must not be reported as a KX failure: {response}"
    );
}

#[tokio::test]
async fn strict_mode_rejects_classical_only_upstream() {
    let upstream = start_upstream(false, false).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(response.contains("PQC_HANDSHAKE_REQUIRED"), "{response}");
}

#[tokio::test]
async fn legacy_mode_allows_classical_upstream_and_warns() {
    let upstream = start_upstream(false, false).await;
    let (proxy, _dir, _handle) =
        start_proxy(&upstream, true, Some("test-token"), None, 1024 * 1024, None).await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(
        header(&response, "x-pqc-transport").as_deref(),
        Some("X25519")
    );
    assert_eq!(
        header(&response, "x-pqc-transport-warning").as_deref(),
        Some("LEGACY_ECC_ONLY")
    );
}

#[tokio::test]
async fn health_reports_strict_mode_and_group() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\"mode\":\"strict_pqc\""), "{response}");
    assert!(response.contains("X25519MLKEM768"), "{response}");
}

#[tokio::test]
async fn matching_spki_pin_is_accepted() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        Some(&upstream.spki_sha256),
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[tokio::test]
async fn wrong_spki_pin_is_rejected() {
    let upstream = start_upstream(true, false).await;
    let wrong = "00".repeat(32);
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        Some(wrong.as_str()),
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(
        response.contains("UPSTREAM_CERT_PIN_MISMATCH"),
        "{response}"
    );
}

#[tokio::test]
async fn require_pqc_cert_accepts_mldsa_certificate() {
    let upstream = start_upstream_mldsa(false).await;
    let (proxy, _dir, _handle) = start_proxy_with_policy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
        true,
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(
        header(&response, "x-pqc-transport").as_deref(),
        Some("X25519MLKEM768")
    );
}

#[tokio::test]
async fn require_pqc_cert_rejects_classical_certificate() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) = start_proxy_with_policy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
        true,
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(response.contains("PQC_CERTIFICATE_REQUIRED"), "{response}");
}

#[tokio::test]
async fn client_token_is_enforced() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        Some("local-client-token"),
        1024 * 1024,
        None,
    )
    .await;
    let denied = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
    let allowed = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nX-PQC-Proxy-Token: local-client-token\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(allowed.starts_with("HTTP/1.1 200"), "{allowed}");
}

#[tokio::test]
async fn non_api_paths_are_rejected() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) = start_proxy(
        &upstream,
        false,
        Some("test-token"),
        None,
        1024 * 1024,
        None,
    )
    .await;
    let response = raw_request(
        proxy,
        "GET /admin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
}

#[tokio::test]
async fn explicit_plaintext_loopback_upstream_is_dev_mode() {
    let (upstream, _upstream_handle) = start_plain_upstream().await;
    let (proxy, _dir, _handle) = start_proxy_plain(upstream, Some("test-token")).await;
    let response = raw_request(
        proxy,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("plain-upstream"), "{response}");
    assert_eq!(
        header(&response, "x-pqc-transport").as_deref(),
        Some("PLAINTEXT_DEV")
    );
    assert_eq!(
        header(&response, "x-pqc-transport-warning").as_deref(),
        Some("PLAINTEXT_DEV_UPSTREAM")
    );
    let health = raw_request(
        proxy,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(health.contains("\"mode\":\"plaintext_dev\""), "{health}");
}

#[tokio::test]
async fn per_client_rate_limit_returns_client_rate_limited() {
    let (upstream, _upstream_handle) = start_plain_upstream().await;
    let (proxy, _dir, _handle) =
        start_proxy_plain_with_rates(upstream, Some("test-token"), 0, 2, 1024 * 1024).await;
    let request = "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    assert!(raw_request(proxy, request)
        .await
        .starts_with("HTTP/1.1 200"));
    assert!(raw_request(proxy, request)
        .await
        .starts_with("HTTP/1.1 200"));
    let third = raw_request(proxy, request).await;
    assert!(third.starts_with("HTTP/1.1 429"), "{third}");
    assert!(third.contains("CLIENT_RATE_LIMITED"), "{third}");

    let metrics = raw_request(
        proxy,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        metrics.contains("dkg_pqc_proxy_client_rate_limited_total 1"),
        "{metrics}"
    );
}

#[tokio::test]
async fn sse_upstream_is_streamed_and_marked() {
    let (upstream, _upstream_handle) = start_plain_upstream().await;
    let (proxy, _dir, _handle) = start_proxy_plain(upstream, Some("test-token")).await;
    let response = raw_request(
        proxy,
        "GET /api/stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("data: one"), "{response}");
    assert!(response.contains("data: two"), "{response}");
    assert_eq!(
        header(&response, "x-pqc-stream").as_deref(),
        Some("sse"),
        "{response}"
    );
    let metrics = raw_request(
        proxy,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        metrics.contains("dkg_pqc_proxy_sse_streams_total 1"),
        "{metrics}"
    );
}

#[tokio::test]
async fn sse_events_are_forwarded_without_waiting_for_eof() {
    let (upstream, _upstream_handle) = start_slow_sse_upstream().await;
    let (proxy, _dir, _handle) = start_proxy_plain(upstream, None).await;
    let mut stream = TcpStream::connect(proxy).await.expect("connect proxy");
    stream
        .write_all(b"GET /api/stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write SSE request");

    let started = Instant::now();
    let first = read_until(&mut stream, b"data: one", Duration::from_secs(3)).await;
    let first_elapsed = started.elapsed();
    let first_text = String::from_utf8_lossy(&first);
    assert!(first_text.starts_with("HTTP/1.1 200"), "{first_text}");
    assert_eq!(
        header(&first_text, "x-pqc-stream").as_deref(),
        Some("sse"),
        "{first_text}"
    );
    assert!(
        first_elapsed < Duration::from_millis(500),
        "first SSE event was buffered for {first_elapsed:?}"
    );

    let second = read_until(&mut stream, b"data: two", Duration::from_secs(3)).await;
    let total_elapsed = started.elapsed();
    let second_text = String::from_utf8_lossy(&second);
    assert!(second_text.contains("data: two"), "{second_text}");
    assert!(
        total_elapsed >= Duration::from_millis(500),
        "second SSE event arrived before the upstream delay: {total_elapsed:?}"
    );
}

#[tokio::test]
async fn sse_backpressure_bounds_upstream_buffering() {
    const TOTAL: usize = 64 * 1024 * 1024;
    const LIMIT: u64 = 16 * 1024 * 1024;

    let (upstream, _upstream_handle, written) = start_large_sse_upstream(TOTAL).await;
    let (proxy, _dir, _handle) =
        start_proxy_plain_with_limit(upstream, None, 128 * 1024 * 1024).await;
    let mut stream = TcpStream::connect(proxy).await.expect("connect proxy");
    stream
        .write_all(
            b"GET /api/backpressure HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write backpressure request");

    let headers = read_until(&mut stream, b"\r\n\r\n", Duration::from_secs(5)).await;
    let header_text = String::from_utf8_lossy(&headers);
    assert!(header_text.starts_with("HTTP/1.1 200"), "{header_text}");

    // Stop reading. A streaming proxy fills the socket buffers and then stops
    // polling the upstream; a buffering proxy would drain the whole stream.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let paused_bytes = written.load(Ordering::Relaxed);
    assert!(
        paused_bytes < TOTAL as u64,
        "upstream wrote the whole {TOTAL}-byte stream while downstream was paused"
    );
    assert!(
        paused_bytes <= LIMIT,
        "upstream buffered {paused_bytes} bytes while downstream was paused (limit {LIMIT})"
    );

    // Resume reading; the remainder must still flow and the upstream must finish.
    let mut received = headers.len();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(15), stream.read(&mut buffer)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => received += read,
            Ok(Err(error)) => panic!("stream read failed: {error}"),
            Err(_) => panic!("timed out draining the backpressure stream"),
        }
    }
    assert!(
        received > TOTAL,
        "received {received} wire bytes for a {TOTAL}-byte payload"
    );
    assert_eq!(written.load(Ordering::Relaxed), TOTAL as u64);
}

#[tokio::test]
async fn global_rate_limit_returns_429_and_counts_rejections() {
    let (upstream, _upstream_handle) = start_plain_upstream().await;
    let (proxy, _dir, _handle) = start_proxy_plain_with_rate(upstream, Some("test-token"), 2).await;
    let request = "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let first = raw_request(proxy, request).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let second = raw_request(proxy, request).await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    let third = raw_request(proxy, request).await;
    assert!(third.starts_with("HTTP/1.1 429"), "{third}");
    assert!(third.contains("RATE_LIMITED"), "{third}");

    let metrics = raw_request(
        proxy,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        metrics.contains("dkg_pqc_proxy_rate_limited_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("dkg_pqc_proxy_responses_2xx_total 2"),
        "{metrics}"
    );
    assert!(
        metrics.contains("dkg_pqc_proxy_duration_count 2"),
        "{metrics}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_requests_are_served() {
    let (upstream, _upstream_handle) = start_plain_upstream().await;
    let (proxy, _dir, _handle) = start_proxy_plain(upstream, Some("test-token")).await;
    let request = "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let mut tasks = Vec::new();
    for _ in 0..32 {
        tasks.push(tokio::spawn(
            async move { raw_request(proxy, request).await },
        ));
    }
    for task in tasks {
        let response = task.await.expect("join request");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }
    let metrics = raw_request(
        proxy,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        metrics.contains("dkg_pqc_proxy_responses_2xx_total 32"),
        "{metrics}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "long soak; run explicitly with --ignored"]
async fn soak_proxy_requests() {
    let seconds = std::env::var("PQC_PROXY_SOAK_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(30)
        .clamp(1, 600);
    let workers = std::env::var("PQC_PROXY_SOAK_WORKERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(4)
        .clamp(1, 64);
    let (upstream, _upstream_handle) = start_plain_upstream().await;
    let (proxy, _dir, _handle) = start_proxy_plain(upstream, Some("test-token")).await;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let request = "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let mut tasks = Vec::new();
    for _ in 0..workers {
        tasks.push(tokio::spawn(async move {
            let mut count = 0u64;
            while Instant::now() < deadline {
                let response = raw_request(proxy, request).await;
                assert!(response.starts_with("HTTP/1.1 200"), "{response}");
                count += 1;
                // Each raw request opens two TCP connections (client and
                // upstream), so pace the soak to avoid exhausting the Windows
                // ephemeral port range. This is a longevity check, not a
                // maximum-throughput benchmark.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            count
        }));
    }
    let mut total = 0u64;
    for task in tasks {
        total += task.await.expect("soak worker");
    }
    assert!(total > 0, "soak produced no requests");
    let metrics = raw_request(
        proxy,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        metrics.contains(&format!("dkg_pqc_proxy_responses_2xx_total {total}")),
        "soak count mismatch: total={total} metrics={metrics}"
    );
}

#[tokio::test]
async fn oversized_request_body_is_rejected() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) =
        start_proxy(&upstream, false, Some("test-token"), None, 1024, None).await;
    let payload = "x".repeat(4096);
    let request = format!(
        "POST /api/knowledge-assets HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let response = raw_request(proxy, &request).await;
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");
}

#[tokio::test]
async fn oversized_upstream_response_maps_to_stable_code() {
    let upstream = start_upstream(true, false).await;
    let (proxy, _dir, _handle) =
        start_proxy(&upstream, false, Some("test-token"), None, 1024, None).await;
    let request =
        "GET /api/oversized-response HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let response = raw_request(proxy, request).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(
        response.contains("UPSTREAM_RESPONSE_TOO_LARGE"),
        "{response}"
    );
}
