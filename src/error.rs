use axum::response::{IntoResponse, Response};
use axum::Json;
use http::StatusCode;
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("upstream I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("upstream HTTP error: {0}")]
    Http(#[from] hyper::Error),

    #[error("upstream TLS handshake failed: {0}")]
    TlsHandshake(String),

    #[error("PQC handshake required; negotiated group: {0}")]
    PqcRequired(String),

    #[error("upstream certificate pin mismatch: {0}")]
    CertPinMismatch(String),

    #[error("upstream certificate is not ML-DSA signed: {0}")]
    PqcCertRequired(String),

    #[error("upstream certificate is invalid: {0}")]
    CertificateInvalid(String),

    #[error("upstream request timed out")]
    Timeout,

    #[error("request body is too large")]
    PayloadTooLarge,

    #[error("upstream response is too large")]
    ResponseTooLarge,

    #[error("unauthorized")]
    Unauthorized,

    #[error("rate limit exceeded")]
    RateLimited,

    #[error("per-client rate limit exceeded")]
    ClientRateLimited,

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("upstream error: {0}")]
    Upstream(String),
}

impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Config(message) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "PROXY_CONFIG_ERROR",
                message,
            ),
            Self::Io(error) => (
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_IO_ERROR",
                error.to_string(),
            ),
            Self::Http(error) => (
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_HTTP_ERROR",
                error.to_string(),
            ),
            Self::TlsHandshake(message) => {
                (StatusCode::BAD_GATEWAY, "UPSTREAM_TLS_FAILED", message)
            }
            Self::PqcRequired(group) => (
                StatusCode::BAD_GATEWAY,
                "PQC_HANDSHAKE_REQUIRED",
                format!("upstream did not negotiate X25519MLKEM768 (negotiated: {group})"),
            ),
            Self::CertPinMismatch(message) => (
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_CERT_PIN_MISMATCH",
                message,
            ),
            Self::PqcCertRequired(algorithm) => (
                StatusCode::BAD_GATEWAY,
                "PQC_CERTIFICATE_REQUIRED",
                format!(
                    "upstream leaf certificate signature algorithm is {algorithm}, expected ML-DSA-44/65/87"
                ),
            ),
            Self::CertificateInvalid(message) => (
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_CERT_INVALID",
                message,
            ),
            Self::Timeout => (
                StatusCode::GATEWAY_TIMEOUT,
                "UPSTREAM_TIMEOUT",
                "upstream request timed out".to_string(),
            ),
            Self::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
                "request body exceeds the configured limit".to_string(),
            ),
            Self::ResponseTooLarge => (
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_RESPONSE_TOO_LARGE",
                "upstream response exceeds the configured limit".to_string(),
            ),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "missing or invalid X-PQC-Proxy-Token".to_string(),
            ),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "global proxy request budget exhausted; retry later".to_string(),
            ),
            Self::ClientRateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "CLIENT_RATE_LIMITED",
                "per-client request budget exhausted; retry later".to_string(),
            ),
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, "BAD_REQUEST", message),
            Self::Upstream(message) => (StatusCode::BAD_GATEWAY, "UPSTREAM_ERROR", message),
        };
        (
            status,
            Json(json!({
                "ok": false,
                "code": code,
                "error": message,
            })),
        )
            .into_response()
    }
}
