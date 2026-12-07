use crate::config::ProxyConfig;
use crate::error::ProxyError;
use crate::upstream::{
    connect_upstream, legacy_kx_group_names, strict_kx_group_names, UpstreamTarget, PQC_GROUP,
};
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use http::header::{HeaderName, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderMap, HeaderValue, StatusCode, Version};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper_util::rt::TokioIo;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use subtle::ConstantTimeEq;
use tokio::time::timeout;
use tracing::{debug, info, warn};

pub struct AppState {
    pub config: Arc<ProxyConfig>,
    pub client_config: Arc<rustls::ClientConfig>,
    pub target: UpstreamTarget,
    pub metrics: Arc<Metrics>,
    pub rate_limiter: RateLimiter,
    pub client_rate_limiter: PerClientRateLimiter,
}

const AUTH_FAILURE_LIMIT_PER_MINUTE: u32 = 30;

/// Process-wide token bucket. The bucket capacity is the configured per-minute
/// budget and refills continuously at `budget / 60` tokens per second.
pub struct RateLimiter {
    bucket: Mutex<Bucket>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    pub fn new(budget_per_minute: u32) -> Self {
        Self {
            bucket: Mutex::new(Bucket {
                tokens: f64::from(budget_per_minute),
                last: Instant::now(),
            }),
        }
    }

    pub fn allow(&self, budget_per_minute: u32) -> bool {
        if budget_per_minute == 0 {
            return true;
        }
        let capacity = f64::from(budget_per_minute);
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.last = now;
        bucket.tokens = (bucket.tokens + elapsed * capacity / 60.0).min(capacity);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-client token buckets keyed by mTLS fingerprint or peer IP.
pub struct PerClientRateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
    last_prune: Mutex<Instant>,
}

impl Default for PerClientRateLimiter {
    fn default() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            last_prune: Mutex::new(Instant::now()),
        }
    }
}

impl PerClientRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow(&self, key: &str, budget_per_minute: u32) -> bool {
        if budget_per_minute == 0 {
            return true;
        }
        let now = Instant::now();
        {
            let mut last_prune = self
                .last_prune
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if now.duration_since(*last_prune).as_secs() >= 60 {
                let mut buckets = self
                    .buckets
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                buckets.retain(|_, bucket| now.duration_since(bucket.last).as_secs() < 600);
                if buckets.len() > 4096 {
                    buckets.clear();
                }
                *last_prune = now;
            }
        }
        let capacity = f64::from(budget_per_minute);
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bucket = buckets.entry(key.to_string()).or_insert(Bucket {
            tokens: capacity,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.last = now;
        bucket.tokens = (bucket.tokens + elapsed * capacity / 60.0).min(capacity);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub requests_total: AtomicU64,
    pub upstream_hybrid_total: AtomicU64,
    pub upstream_legacy_total: AtomicU64,
    pub handshake_failures_total: AtomicU64,
    pub upstream_errors_total: AtomicU64,
    pub client_auth_failures_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub client_rate_limited_total: AtomicU64,
    pub request_bytes_total: AtomicU64,
    pub response_bytes_total: AtomicU64,
    pub responses_2xx_total: AtomicU64,
    pub responses_3xx_total: AtomicU64,
    pub responses_4xx_total: AtomicU64,
    pub responses_5xx_total: AtomicU64,
    pub duration_ms_total: AtomicU64,
    pub duration_count: AtomicU64,
    pub sse_streams_total: AtomicU64,
}

impl Metrics {
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn add(counter: &AtomicU64, value: u64) {
        counter.fetch_add(value, Ordering::Relaxed);
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .fallback(proxy_handler)
        .layer(middleware::from_fn(identity_layer))
        .with_state(state)
}

async fn identity_layer(mut request: Request, next: Next) -> Response {
    if request
        .extensions()
        .get::<crate::mtls::ClientIdentity>()
        .is_none()
    {
        let peer_ip = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|connect_info| connect_info.0.ip())
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        request
            .extensions_mut()
            .insert(crate::mtls::ClientIdentity::anonymous(peer_ip));
    }
    next.run(request).await
}

async fn health(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let kx_groups = if state.config.allow_legacy_tls {
        legacy_kx_group_names()
    } else {
        strict_kx_group_names()
    };
    let mode = if state.config.upstream.scheme() == "http" && state.config.allow_plaintext_upstream
    {
        "plaintext_dev"
    } else if state.config.allow_legacy_tls {
        "legacy_allowed"
    } else {
        "strict_pqc"
    };
    Json(json!({
        "status": "ok",
        "mode": mode,
        "upstream": state.target.authority,
        "tls13Only": true,
        "kxGroups": kx_groups,
        "allowLegacyTls": state.config.allow_legacy_tls,
        "upstreamSpkiPinned": state.config.upstream_spki_sha256.is_some(),
        "allowPlaintextUpstream": state.config.allow_plaintext_upstream,
        "requirePqcCert": state.config.require_pqc_cert,
        "upstreamAuth": state.config.bearer_token.is_some(),
        "clientAuth": state.config.client_token.is_some(),
        "maxBodyBytes": state.config.max_body_bytes,
        "timeoutSecs": state.config.timeout.as_secs(),
        "rateLimitPerMinute": state.config.rate_limit_per_minute,
        "rateLimitPerClientPerMinute": state.config.rate_limit_per_client_per_minute,
        "mtlsListen": state.config.mtls_listen.map(|value| value.to_string()),
        "mtlsClientAuth": state.config.client_ca.is_some(),
        "mtlsCrl": state.config.client_crl.is_some(),
        "mtlsClientMaterialReloadSecs": state.config.client_material_reload_secs,
        "allowUnauthenticatedClients": state.config.allow_unauthenticated_clients,
        "http2Upstream": state.config.http2_upstream,
        "note": "X25519MLKEM768 protects key exchange; certificate authentication is validated but PQC certificate authority is not asserted."
    }))
}

async fn metrics(State(state): State<Arc<AppState>>) -> String {
    let metrics = &state.metrics;
    format!(
        "# HELP dkg_pqc_proxy_requests_total Total requests handled by the proxy.\n\
         # TYPE dkg_pqc_proxy_requests_total counter\n\
         dkg_pqc_proxy_requests_total {}\n\
         # HELP dkg_pqc_proxy_upstream_hybrid_total Upstream connections using X25519MLKEM768.\n\
         # TYPE dkg_pqc_proxy_upstream_hybrid_total counter\n\
         dkg_pqc_proxy_upstream_hybrid_total {}\n\
         # HELP dkg_pqc_proxy_upstream_legacy_total Upstream connections using a classical group.\n\
         # TYPE dkg_pqc_proxy_upstream_legacy_total counter\n\
         dkg_pqc_proxy_upstream_legacy_total {}\n\
         # HELP dkg_pqc_proxy_handshake_failures_total Upstream TLS handshake failures.\n\
         # TYPE dkg_pqc_proxy_handshake_failures_total counter\n\
         dkg_pqc_proxy_handshake_failures_total {}\n\
         # HELP dkg_pqc_proxy_upstream_errors_total Upstream request/response errors.\n\
         # TYPE dkg_pqc_proxy_upstream_errors_total counter\n\
         dkg_pqc_proxy_upstream_errors_total {}\n\
         # HELP dkg_pqc_proxy_client_auth_failures_total Client token failures.\n\
         # TYPE dkg_pqc_proxy_client_auth_failures_total counter\n\
         dkg_pqc_proxy_client_auth_failures_total {}\n\
         # HELP dkg_pqc_proxy_rate_limited_total Requests rejected by the global rate limiter.\n\
         # TYPE dkg_pqc_proxy_rate_limited_total counter\n\
         dkg_pqc_proxy_rate_limited_total {}\n\
         # HELP dkg_pqc_proxy_client_rate_limited_total Requests rejected by the per-client limiter.\n\
         # TYPE dkg_pqc_proxy_client_rate_limited_total counter\n\
         dkg_pqc_proxy_client_rate_limited_total {}\n\
         # HELP dkg_pqc_proxy_request_bytes_total Proxied request body bytes.\n\
         # TYPE dkg_pqc_proxy_request_bytes_total counter\n\
         dkg_pqc_proxy_request_bytes_total {}\n\
         # HELP dkg_pqc_proxy_response_bytes_total Proxied response body bytes.\n\
         # TYPE dkg_pqc_proxy_response_bytes_total counter\n\
         dkg_pqc_proxy_response_bytes_total {}\n\
         # HELP dkg_pqc_proxy_responses_total Proxied responses by status class.\n\
         # TYPE dkg_pqc_proxy_responses_total counter\n\
         dkg_pqc_proxy_responses_2xx_total {}\n\
         dkg_pqc_proxy_responses_3xx_total {}\n\
         dkg_pqc_proxy_responses_4xx_total {}\n\
         dkg_pqc_proxy_responses_5xx_total {}\n\
         # HELP dkg_pqc_proxy_duration_ms_total Cumulative proxied request duration.\n\
         # TYPE dkg_pqc_proxy_duration_ms_total counter\n\
         dkg_pqc_proxy_duration_ms_total {}\n\
         # HELP dkg_pqc_proxy_duration_count Proxied request duration samples.\n\
         # TYPE dkg_pqc_proxy_duration_count counter\n\
         dkg_pqc_proxy_duration_count {}\n\
         # HELP dkg_pqc_proxy_sse_streams_total SSE responses streamed without buffering.\n\
         # TYPE dkg_pqc_proxy_sse_streams_total counter\n\
         dkg_pqc_proxy_sse_streams_total {}\n",
        metrics.requests_total.load(Ordering::Relaxed),
        metrics.upstream_hybrid_total.load(Ordering::Relaxed),
        metrics.upstream_legacy_total.load(Ordering::Relaxed),
        metrics.handshake_failures_total.load(Ordering::Relaxed),
        metrics.upstream_errors_total.load(Ordering::Relaxed),
        metrics.client_auth_failures_total.load(Ordering::Relaxed),
        metrics.rate_limited_total.load(Ordering::Relaxed),
        metrics.client_rate_limited_total.load(Ordering::Relaxed),
        metrics.request_bytes_total.load(Ordering::Relaxed),
        metrics.response_bytes_total.load(Ordering::Relaxed),
        metrics.responses_2xx_total.load(Ordering::Relaxed),
        metrics.responses_3xx_total.load(Ordering::Relaxed),
        metrics.responses_4xx_total.load(Ordering::Relaxed),
        metrics.responses_5xx_total.load(Ordering::Relaxed),
        metrics.duration_ms_total.load(Ordering::Relaxed),
        metrics.duration_count.load(Ordering::Relaxed),
        metrics.sse_streams_total.load(Ordering::Relaxed),
    )
}

async fn proxy_handler(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<crate::mtls::ClientIdentity>,
    request: Request,
) -> Result<Response, ProxyError> {
    Metrics::inc(&state.metrics.requests_total);
    let started = Instant::now();

    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    if !is_allowed_path(path) {
        return Err(ProxyError::BadRequest(
            "this proxy only forwards /api/ and /.well-known/ paths".to_string(),
        ));
    }

    let client_key = identity.rate_key();
    if let Some(expected) = &state.config.client_token {
        let provided = parts
            .headers
            .get("x-pqc-proxy-token")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if provided.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
            Metrics::inc(&state.metrics.client_auth_failures_total);
            // Do not let unauthenticated attempts consume the shared budget
            // used by valid clients. A separate per-client failure bucket
            // bounds brute force without starving authenticated traffic.
            let failure_key = format!("authfail:{client_key}");
            if !state
                .client_rate_limiter
                .allow(&failure_key, AUTH_FAILURE_LIMIT_PER_MINUTE)
            {
                Metrics::inc(&state.metrics.rate_limited_total);
                return Err(ProxyError::RateLimited);
            }
            return Err(ProxyError::Unauthorized);
        }
    }

    if !state.rate_limiter.allow(state.config.rate_limit_per_minute) {
        Metrics::inc(&state.metrics.rate_limited_total);
        warn!(path = %path, "proxy rate limit exceeded");
        return Err(ProxyError::RateLimited);
    }

    if !state
        .client_rate_limiter
        .allow(&client_key, state.config.rate_limit_per_client_per_minute)
    {
        Metrics::inc(&state.metrics.client_rate_limited_total);
        warn!(path = %path, client = %client_key, "per-client rate limit exceeded");
        return Err(ProxyError::ClientRateLimited);
    }

    let limited_body = Limited::new(body, state.config.max_body_bytes);
    let body_bytes = match timeout(state.config.timeout, limited_body.collect()).await {
        Err(_) => return Err(ProxyError::Timeout),
        Ok(Err(_)) => return Err(ProxyError::PayloadTooLarge),
        Ok(Ok(collected)) => collected.to_bytes(),
    };
    let request_bytes = body_bytes.len() as u64;
    Metrics::add(&state.metrics.request_bytes_total, request_bytes);

    let uri = state.target.request_uri(
        parts
            .uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/"),
    )?;

    let mut upstream_request = http::Request::builder()
        .method(parts.method.clone())
        .uri(uri)
        .version(Version::HTTP_11)
        .body(Full::new(body_bytes))
        .map_err(|error| {
            ProxyError::BadRequest(format!("could not build upstream request: {error}"))
        })?;

    let request_connection_tokens = connection_token_set(&parts.headers);
    let headers = upstream_request.headers_mut();
    for (name, value) in parts.headers.iter() {
        if should_forward_request_header(name, &request_connection_tokens) {
            headers.insert(name.clone(), value.clone());
        }
    }
    headers.insert(
        HOST,
        HeaderValue::from_str(&state.target.authority)
            .map_err(|error| ProxyError::Config(format!("invalid Host header: {error}")))?,
    );
    if let Some(token) = &state.config.bearer_token {
        let value = format!("Bearer {}", token.as_str());
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&value)
                .map_err(|error| ProxyError::Config(format!("invalid bearer token: {error}")))?,
        );
    }
    headers.insert(
        HeaderName::from_static("x-dkg-pqc-proxy"),
        HeaderValue::from_static("1"),
    );

    let connection = match timeout(
        state.config.timeout,
        connect_upstream(&state.config, state.client_config.clone(), &state.target),
    )
    .await
    {
        Err(_) => {
            Metrics::inc(&state.metrics.handshake_failures_total);
            return Err(ProxyError::Timeout);
        }
        Ok(Err(error)) => {
            Metrics::inc(&state.metrics.handshake_failures_total);
            return Err(error);
        }
        Ok(Ok(connection)) => connection,
    };
    let group = connection.group.clone();
    let plaintext = connection.plaintext;
    let http2 = connection.http2;
    if group == PQC_GROUP {
        Metrics::inc(&state.metrics.upstream_hybrid_total);
    } else {
        Metrics::inc(&state.metrics.upstream_legacy_total);
    }
    if http2 {
        let path = upstream_request
            .uri()
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        let absolute = format!(
            "{}://{}{}",
            state.config.upstream.scheme(),
            state.target.authority,
            path
        );
        *upstream_request.uri_mut() = absolute.parse().map_err(|error| {
            ProxyError::Upstream(format!("invalid HTTP/2 absolute URI: {error}"))
        })?;
    }
    *upstream_request.version_mut() = if http2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };

    let upstream_response = if http2 {
        let (mut sender, connection_task) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(connection.stream),
        )
        .await
        .map_err(|error| ProxyError::TlsHandshake(error.to_string()))?;
        tokio::spawn(async move {
            if let Err(error) = connection_task.await {
                debug!(%error, "upstream HTTP/2 connection closed");
            }
        });
        timeout(state.config.timeout, sender.send_request(upstream_request))
            .await
            .map_err(|_| ProxyError::Timeout)?
            .map_err(|error| {
                Metrics::inc(&state.metrics.upstream_errors_total);
                ProxyError::Http(error)
            })?
    } else {
        let (mut sender, connection_task) =
            hyper::client::conn::http1::handshake(TokioIo::new(connection.stream))
                .await
                .map_err(|error| ProxyError::TlsHandshake(error.to_string()))?;
        tokio::spawn(async move {
            if let Err(error) = connection_task.await {
                debug!(%error, "upstream HTTP/1.1 connection closed");
            }
        });
        timeout(state.config.timeout, sender.send_request(upstream_request))
            .await
            .map_err(|_| ProxyError::Timeout)?
            .map_err(|error| {
                Metrics::inc(&state.metrics.upstream_errors_total);
                ProxyError::Http(error)
            })?
    };

    let status = upstream_response.status();
    let upstream_headers = upstream_response.headers().clone();
    let is_sse = upstream_headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/event-stream"));
    let response_body = Limited::new(upstream_response.into_body(), state.config.max_body_bytes);
    if is_sse {
        Metrics::inc(&state.metrics.sse_streams_total);
        match status.as_u16() / 100 {
            2 => Metrics::inc(&state.metrics.responses_2xx_total),
            3 => Metrics::inc(&state.metrics.responses_3xx_total),
            4 => Metrics::inc(&state.metrics.responses_4xx_total),
            5 => Metrics::inc(&state.metrics.responses_5xx_total),
            _ => {}
        }
        let duration_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        Metrics::add(&state.metrics.duration_ms_total, duration_ms);
        Metrics::inc(&state.metrics.duration_count);
        if state.config.audit_log {
            info!(
                method = %parts.method,
                path = %path,
                status = status.as_u16(),
                duration_ms,
                group = %group,
                http2,
                request_bytes,
                stream = "sse",
                "proxy audit"
            );
        }
        let mut response = Response::builder()
            .status(status)
            .body(Body::new(response_body))
            .map_err(|error| {
                ProxyError::Upstream(format!("could not build SSE response: {error}"))
            })?;
        let response_connection_tokens = connection_token_set(&upstream_headers);
        let headers = response.headers_mut();
        for (name, value) in upstream_headers.iter() {
            if should_forward_response_header(name, &response_connection_tokens) {
                headers.insert(name.clone(), value.clone());
            }
        }
        headers.insert(
            HeaderName::from_static("x-pqc-transport"),
            HeaderValue::from_str(&group)
                .map_err(|error| ProxyError::Upstream(format!("invalid group header: {error}")))?,
        );
        headers.insert(
            HeaderName::from_static("x-pqc-http"),
            HeaderValue::from_static(if http2 { "h2" } else { "http/1.1" }),
        );
        headers.insert(
            HeaderName::from_static("x-pqc-auth"),
            HeaderValue::from_static(if plaintext {
                "PLAINTEXT_DEV_UPSTREAM"
            } else {
                "CERT_CHAIN_VALIDATED_PQC_AUTH_NOT_ASSERTED"
            }),
        );
        insert_transport_warning(headers, plaintext, &group);
        headers.insert(
            HeaderName::from_static("x-pqc-stream"),
            HeaderValue::from_static("sse"),
        );
        return Ok(response);
    }
    let response_bytes = match timeout(state.config.timeout, response_body.collect()).await {
        Err(_) => return Err(ProxyError::Timeout),
        Ok(Err(error)) => {
            Metrics::inc(&state.metrics.upstream_errors_total);
            if error.downcast_ref::<LengthLimitError>().is_some()
                || error.to_string().contains("length limit exceeded")
            {
                return Err(ProxyError::ResponseTooLarge);
            }
            return Err(ProxyError::Upstream(error.to_string()));
        }
        Ok(Ok(collected)) => collected.to_bytes(),
    };

    let response_content_length = response_bytes.len();
    let mut response = Response::builder()
        .status(status)
        .body(Body::from(response_bytes))
        .map_err(|error| ProxyError::Upstream(format!("could not build response: {error}")))?;

    let response_connection_tokens = connection_token_set(&upstream_headers);
    let headers = response.headers_mut();
    for (name, value) in upstream_headers.iter() {
        if should_forward_response_header(name, &response_connection_tokens) {
            headers.insert(name.clone(), value.clone());
        }
    }
    headers.insert(
        HeaderName::from_static("x-pqc-transport"),
        HeaderValue::from_str(&group)
            .map_err(|error| ProxyError::Upstream(format!("invalid group header: {error}")))?,
    );
    headers.insert(
        HeaderName::from_static("x-pqc-http"),
        HeaderValue::from_static(if http2 { "h2" } else { "http/1.1" }),
    );
    headers.insert(
        HeaderName::from_static("x-pqc-auth"),
        HeaderValue::from_static(if plaintext {
            "PLAINTEXT_DEV_UPSTREAM"
        } else {
            "CERT_CHAIN_VALIDATED_PQC_AUTH_NOT_ASSERTED"
        }),
    );
    if plaintext {
        headers.insert(
            HeaderName::from_static("x-pqc-transport-warning"),
            HeaderValue::from_static("PLAINTEXT_DEV_UPSTREAM"),
        );
        warn!("plaintext loopback upstream accepted; this is a development mode");
    } else if group != PQC_GROUP {
        headers.insert(
            HeaderName::from_static("x-pqc-transport-warning"),
            HeaderValue::from_static("LEGACY_ECC_ONLY"),
        );
        warn!(%group, "legacy upstream key exchange accepted");
    }
    insert_transport_warning(headers, plaintext, &group);
    headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&response_content_length.to_string())
            .map_err(|error| ProxyError::Upstream(format!("invalid content length: {error}")))?,
    );

    Metrics::add(
        &state.metrics.response_bytes_total,
        response_content_length as u64,
    );
    match status.as_u16() / 100 {
        2 => Metrics::inc(&state.metrics.responses_2xx_total),
        3 => Metrics::inc(&state.metrics.responses_3xx_total),
        4 => Metrics::inc(&state.metrics.responses_4xx_total),
        5 => Metrics::inc(&state.metrics.responses_5xx_total),
        _ => {}
    }
    let duration_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    Metrics::add(&state.metrics.duration_ms_total, duration_ms);
    Metrics::inc(&state.metrics.duration_count);
    if state.config.audit_log {
        info!(
            method = %parts.method,
            path = %path,
            status = status.as_u16(),
            duration_ms,
            group = %group,
            http2,
            request_bytes,
            response_bytes = response_content_length,
            "proxy audit"
        );
    }

    if status == StatusCode::BAD_GATEWAY {
        warn!("upstream returned 502");
    }

    Ok(response)
}

fn connection_token_set(headers: &HeaderMap) -> HashSet<String> {
    headers
        .get_all("connection")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn is_allowed_path(path: &str) -> bool {
    if !(path.starts_with("/api/") || path.starts_with("/.well-known/")) {
        return false;
    }
    if path.contains('\\') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }
    !path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
}

fn should_forward_request_header(name: &HeaderName, connection_tokens: &HashSet<String>) -> bool {
    if connection_tokens.contains(name.as_str()) {
        return false;
    }
    !matches!(
        name.as_str(),
        "host"
            | "authorization"
            | "content-length"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "x-pqc-proxy-token"
            | "x-pqc-transport"
            | "x-pqc-transport-warning"
            | "x-pqc-auth"
            | "x-pqc-http"
            | "x-pqc-stream"
            | "x-dkg-pqc-proxy"
    )
}

fn insert_transport_warning(headers: &mut HeaderMap, plaintext: bool, group: &str) {
    if plaintext {
        headers.insert(
            HeaderName::from_static("x-pqc-transport-warning"),
            HeaderValue::from_static("PLAINTEXT_DEV_UPSTREAM"),
        );
        warn!("plaintext loopback upstream accepted; this is a development mode");
    } else if group != PQC_GROUP {
        headers.insert(
            HeaderName::from_static("x-pqc-transport-warning"),
            HeaderValue::from_static("LEGACY_ECC_ONLY"),
        );
        warn!(%group, "legacy upstream key exchange accepted");
    }
}

fn should_forward_response_header(name: &HeaderName, connection_tokens: &HashSet<String>) -> bool {
    if connection_tokens.contains(name.as_str()) {
        return false;
    }
    !matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "x-pqc-transport"
            | "x-pqc-transport-warning"
            | "x-pqc-auth"
            | "x-pqc-http"
            | "x-pqc-stream"
    )
}

#[cfg(test)]
mod tests {
    use super::{is_allowed_path, PerClientRateLimiter};

    #[test]
    fn per_client_buckets_are_independent() {
        let limiter = PerClientRateLimiter::new();
        assert!(limiter.allow("cert:aa", 1));
        assert!(!limiter.allow("cert:aa", 1));
        assert!(limiter.allow("cert:bb", 1));
        assert!(limiter.allow("ip:127.0.0.1", 1));
        assert!(!limiter.allow("ip:127.0.0.1", 1));
        assert!(limiter.allow("anything", 0));
    }

    #[test]
    fn path_allowlist_rejects_traversal() {
        assert!(is_allowed_path("/api/query"));
        assert!(is_allowed_path("/.well-known/dkg"));
        assert!(!is_allowed_path("/other"));
        assert!(!is_allowed_path("/api/../admin"));
        assert!(!is_allowed_path("/api/./admin"));
        assert!(!is_allowed_path("/api/%2e%2e/admin"));
        assert!(!is_allowed_path("/api/%2E/admin"));
        assert!(!is_allowed_path("/api/%2fadmin"));
        assert!(!is_allowed_path("/api/foo\\bar"));
    }
}
