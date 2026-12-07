#![forbid(unsafe_code)]
//! Fail-closed hybrid TLS 1.3 reverse proxy for the OriginTrail DKG V10 HTTP API.
//!
//! Scope is intentionally narrow: this crate is the transport/auth edge, not a
//! second MCP tool surface and not a DKG publisher. It forwards `/api/*` and
//! `/.well-known/*` to a fixed HTTPS upstream, injects a scoped DKG bearer
//! token, and refuses to use an upstream connection that did not negotiate
//! `X25519MLKEM768` in strict mode.

pub mod config;
pub mod error;
pub mod mtls;
pub mod proxy;
pub mod upstream;

pub use config::{Cli, ProxyConfig};
pub use error::ProxyError;
pub use mtls::ClientIdentity;
pub use proxy::{router, AppState, Metrics};
pub use upstream::UpstreamTarget;

use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

pub(crate) const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn build_state(config: ProxyConfig) -> Result<Arc<AppState>, ProxyError> {
    let target = UpstreamTarget::from_url(&config.upstream)?;
    let client_config = upstream::build_client_config(&config)?;
    let rate_limiter = proxy::RateLimiter::new(config.rate_limit_per_minute);
    Ok(Arc::new(AppState {
        config: Arc::new(config),
        client_config,
        target,
        metrics: Arc::new(Metrics::default()),
        rate_limiter,
        client_rate_limiter: proxy::PerClientRateLimiter::new(),
    }))
}

pub async fn serve(config: ProxyConfig) -> Result<(), ProxyError> {
    let listen = config.listen;
    let mode = if config.allow_legacy_tls {
        "legacy_allowed"
    } else {
        "strict_pqc"
    };
    if let Some(mtls_listen) = config.mtls_listen {
        let server_config = mtls::build_server_config(&config)?;
        let client_auth_required =
            config.client_ca.is_some() && !config.allow_unauthenticated_clients;
        let state = build_state(config).await?;
        let listener = tokio::net::TcpListener::bind(mtls_listen)
            .await
            .map_err(ProxyError::Io)?;
        let actual = listener.local_addr().map_err(ProxyError::Io)?;
        info!(
            listen = %actual,
            upstream = %state.target.authority,
            mode,
            client_auth_required,
            "pqc TLS proxy mTLS listener active; plaintext listener disabled"
        );
        if state.config.allow_legacy_tls {
            warn!("legacy TLS fallback is enabled; only use this for a bounded migration window");
        }
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let server = mtls::serve(
            listener,
            state,
            server_config,
            client_auth_required,
            shutdown_rx,
        );
        tokio::pin!(server);
        tokio::select! {
            result = &mut server => return result,
            _ = shutdown_signal() => {}
        }
        let _ = shutdown_tx.send(true);
        return match tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut server).await {
            Ok(result) => result,
            Err(_) => {
                warn!(
                    timeout_secs = SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
                    "mTLS graceful shutdown timed out; closing remaining connections"
                );
                Ok(())
            }
        };
    }

    let state = build_state(config).await?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(ProxyError::Io)?;
    let actual = listener.local_addr().map_err(ProxyError::Io)?;
    info!(
        listen = %actual,
        upstream = %state.target.authority,
        mode,
        "pqc TLS proxy listening"
    );
    if state.config.allow_legacy_tls {
        warn!("legacy TLS fallback is enabled; only use this for a bounded migration window");
    }
    let server = axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal());
    match tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, server).await {
        Ok(result) => result.map_err(ProxyError::Io),
        Err(_) => {
            warn!(
                timeout_secs = SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
                "graceful shutdown timed out; closing remaining connections"
            );
            Ok(())
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            warn!(%error, "could not install Ctrl+C handler");
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => warn!(%error, "could not install SIGTERM handler"),
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    info!("shutdown requested; draining active connections");
}
