# Changelog

All notable changes to `pqc-tls-proxy-connector` are recorded here.

## [0.1.4] - 2026-12-07

### Security

- `--require-pqc-cert` now checks the outer certificate signature algorithm;
  a mismatched inner TBS field cannot satisfy the policy.
- Upstream URLs containing credentials are rejected.
- SSE responses now carry the same plaintext/legacy transport warning header as
  buffered responses.
- Release profile uses `panic = "abort"`.

## [0.1.3] - 2026-12-07

### Fixed

- Client-token authentication now runs before the shared global rate limit;
  unauthenticated attempts use a separate per-client failure bucket, so they
  cannot exhaust the budget used by valid clients.
- Path allowlisting rejects dot segments and percent-encoded separators before
  forwarding.
- The mTLS listener now stops accepting on shutdown and drains active
  connections for up to 30 seconds, matching the plaintext listener.
- Oversized upstream responses now map to `502 UPSTREAM_RESPONSE_TOO_LARGE`
  instead of a generic upstream error.

### Tests

- Added path-traversal, oversized-response and mTLS shutdown coverage
  (32 active tests + 1 opt-in soak).

## [0.1.2] - 2026-12-05

Suite-alignment release. No proxy runtime changes since 0.1.1; the transport,
mTLS, CRL hot reload, SSE, metrics and fail-closed behavior are unchanged.

## [0.1.1] - 2026-12-05

Suite-alignment release. No proxy runtime changes in this patch; the 0.1.0
transport, mTLS, CRL hot reload, SSE and metrics behavior is unchanged.

## [0.1.0] - 2026-12-05

### Added

- Strict TLS 1.3 reverse proxy with `X25519MLKEM768` only by default, negotiated
  group verification and no silent fallback.
- Private CA, optional SPKI pinning and `--require-pqc-cert` ML-DSA certificate
  policy checks for the upstream.
- HTTP/2 ALPN with HTTP/1.1 fallback and SSE pass-through marked
  `X-PQC-STREAM: sse`.
- Bearer-token authentication, path allowlist, request/response body limits,
  timeouts, global and per-client token buckets.
- Prometheus-style metrics, structured audit events and graceful shutdown.
- Optional mTLS listener with client CA, CA-signed CRL revocation, no session
  resumption and per-certificate rate-limit identity.
- Hot reload of client CA/CRL material via `--client-material-reload-secs`, with
  SHA-256 change detection, atomic verifier swap and fail-closed reload errors.
- Slow-SSE timing test and a 64 MiB paused-reader backpressure soak.
- Real TLS integration tests, ML-DSA certificate policy tests, SPKI pin tests,
  mTLS/CRL tests, concurrency and an opt-in soak.

### Security

- Only loopback plaintext upstream mode is available and it is explicitly
  reported as `plaintext_dev`.
- Auth headers from clients are stripped; the proxy injects the DKG bearer
  token from its environment.
- mTLS sessions are not resumable, so every connection re-verifies the client
  certificate.
- Reload failures fail the handshake closed instead of using stale material.

### Known limitations

- Not a FIPS 140-3 validated module.
- A client CA subject change still needs a restart; root hints are fixed at
  startup.
- The proxy is a transport edge; it does not verify PQC seal signatures or DKG
  authorship.
- A live remote multi-node DKG deployment remains external work.
