# pqc-tls-proxy-connector

Standalone, fail-closed **TLS 1.3 hybrid reverse proxy** for the OriginTrail DKG V10
HTTP API.

The proxy is deliberately narrow:

- it listens on loopback by default (`127.0.0.1:8900`);
- it forwards only `/api/*` and `/.well-known/*`;
- it injects a scoped DKG bearer token held by the proxy, never by the agent;
- it requires `X25519MLKEM768` (RFC 10024) in strict mode;
- it rejects a classical-only upstream instead of silently falling back;
- it adds `X-PQC-Transport: X25519MLKEM768` and an honest authentication note.

It is **not** a DKG publisher, a second MCP server, or a generic open proxy. DKG V10
already ships an MCP server with 33 tools; keep that MCP server and point its
`DKG_API` at this proxy when the upstream is remote.

## Why this shape

The original handoff mixed three concerns: TLS transport, DKG publishing, and
MCP tooling. They are separate:

- **TLS transport:** this crate.
- **DKG lifecycle:** `create -> write -> finalize -> share -> publish` on the
  DKG node (`/api/knowledge-assets/...`).
- **MCP:** `@origintrail-official/dkg-mcp` over stdio, using the DKG daemon.

A reverse proxy can protect the HTTP leg without pretending that a single
`POST /dkg/publish` exists. If you need PQC seal signing, run
`pqc-dkg-signer` as a separate local service after `finalize` and before
`share`/`publish`.

## Strict TLS policy

In strict mode the `rustls` provider is configured with **only**
`X25519MLKEM768`, and TLS 1.3 is the only protocol. The proxy also checks
`negotiated_key_exchange_group()` after the handshake. Session resumption and
0-RTT are disabled.

`rustls` is pinned at `0.23.48` or newer because earlier versions were affected by
GHSA-w44r-93j7-qv28, where a server response could influence a later connection
to fall back to classical X25519.

`--allow-legacy-tls` is a bounded migration escape hatch. It adds X25519/P-256/
P-384 to the offer and returns `X-PQC-Transport-Warning: LEGACY_ECC_ONLY` when a
classical group is actually used. Do not enable it permanently.

Optional certificate pinning:

```powershell
# SHA-256 of the leaf certificate SubjectPublicKeyInfo (hex)
cargo run --release -- --upstream https://dkg.example.com:9200 `
  --upstream-spki-sha256 0123...cdef
```

A mismatch fails with `502 UPSTREAM_CERT_PIN_MISMATCH`. Pinning is independent
of the CA chain and is useful for a known DKG deployment or a private ML-DSA CA.
A certificate-chain validation failure returns `502 UPSTREAM_CERT_INVALID`, so
it is not misreported as a key-exchange problem.

## Certificate authentication

Hybrid key exchange protects confidentiality, not the server's certificate
signature. The public web PKI is still classical. `rustls` 0.23.44+ can validate
ML-DSA certificates in a **private** PKI, but this proxy does not assert that the
upstream certificate is PQC. It reports:

```text
X-PQC-Auth: CERT_CHAIN_VALIDATED_PQC_AUTH_NOT_ASSERTED
```

For a full PQC TLS story, deploy a private CA with ML-DSA certificates and use
`--require-pqc-cert`. That flag requires both the leaf certificate signature
algorithm and the leaf SubjectPublicKeyInfo algorithm to be ML-DSA-44/65/87.
A mismatch fails with `502 PQC_CERTIFICATE_REQUIRED`.

This private-PKI path is covered by the integration suite: a generated
ML-DSA-65 certificate and key are served by a local TLS 1.3 upstream and accepted
with `--require-pqc-cert`; an ECDSA certificate is rejected. A production
deployment still needs its own private ML-DSA CA and trust distribution.

## Run

```powershell
$env:DKG_BEARER_TOKEN = "scoped-agent-token"
cargo run --release -- --upstream https://dkg.example.com:9200
```

On Windows, a clean build needs NASM in `PATH` for the aws-lc-rs provider.

With a private CA:

```powershell
cargo run --release -- --upstream https://dkg.internal:9200 --ca-file .\private-ca.pem
```

For a **local DKG development node** that only exposes HTTP on loopback, an
explicit dev escape hatch is available:

```powershell
cargo run --release -- --upstream http://127.0.0.1:19200 --allow-plaintext-upstream
```

This is restricted to `127.0.0.1`, `localhost` or `::1`, cannot be combined with
SPKI pinning or `--require-pqc-cert`, and returns
`X-PQC-Transport: PLAINTEXT_DEV` plus a warning. Do not use it across a network.

With a local client token:

```powershell
$env:DKG_PQC_PROXY_CLIENT_TOKEN = "local-agent-token"
cargo run --release -- --upstream https://dkg.example.com:9200
# Client sends: X-PQC-Proxy-Token: local-agent-token
```

## mTLS listener

For client-certificate authentication, run an HTTPS listener instead of the
plaintext loopback listener:

```powershell
cargo run --release -- `
  --mtls-listen 127.0.0.1:9443 `
  --tls-cert .\certs\proxy-server.pem `
  --tls-key .\certs\proxy-server-key.pem `
  --client-ca .\certs\client-ca.pem `
  --client-crl .\certs\client.crl.pem `
  --client-material-reload-secs 30 `
  --upstream https://dkg.example.com:9200 `
  --rate-limit-per-client-per-minute 600
```

- `--mtls-listen` replaces the plaintext listener; there is no silent fallback.
- TLS 1.3 only; strict mode offers only `X25519MLKEM768`.
- The client certificate must chain to `--client-ca`. Add
  `--allow-unauthenticated-clients` only for a migration window.
- `--client-crl` rejects revoked client certificates; the PEM CRL must be
  issued by the client CA and current at handshake time.
- `--client-material-reload-secs` re-reads the client CA and CRL on handshakes
  after the interval. CRL rotation and same-subject CA renewal no longer need a
  proxy restart. A changed CA subject still needs a restart because root hints
  are fixed; a reload parse/build failure fails the handshake closed.
- mTLS sessions are not resumable, so every connection presents and verifies a
  client certificate.
- Each connection is identified by the SHA-256 of its client certificate leaf;
  per-client limits use `cert:<fingerprint>` and fall back to `ip:<peer>` for
  anonymous TLS.
- `/health` reports `mtlsListen`, `mtlsClientAuth` and the per-client budget.
- Callers must use an HTTPS client with the private CA and client identity. The
  signer reads `DKG_PQC_PROXY_CA` (PEM CA bundle) and
  `DKG_PQC_PROXY_IDENTITY` (combined client cert+key PEM) for this.

`--print-config` prints the resolved configuration with secrets redacted.

A process-wide token bucket can bound request volume before auth and upstream
work:

```powershell
cargo run --release -- --upstream https://dkg.example.com:9200 `
  --rate-limit-per-minute 600
```

`0` disables the limiter. Exhaustion returns `429 RATE_LIMITED`, increments
`dkg_pqc_proxy_rate_limited_total`, and does not contact the upstream. The
bucket capacity is the per-minute budget and refills continuously.

`--rate-limit-per-client-per-minute` adds an independent bucket per mTLS client
fingerprint or peer IP. Exhaustion returns `429 CLIENT_RATE_LIMITED` and
increments `dkg_pqc_proxy_client_rate_limited_total`; other clients are not
affected.

`--http2-upstream` offers `h2` and `http/1.1` via ALPN and uses HTTP/2 when the
upstream selects it; otherwise it stays on HTTP/1.1. Responses report the
selected protocol in `X-PQC-HTTP: h2|http/1.1`, and `/health` reports
`http2Upstream`.

`--audit-log` emits one structured `info` event per proxied request with method,
path, status, duration, negotiated group, HTTP version, and request/response
byte counts. It does not log query strings or tokens.

A TOML config can provide non-secret defaults:

```toml
listen = "127.0.0.1:8900"
upstream = "https://dkg.example.com:9200"
allow_legacy_tls = false
ca_file = "C:\\certs\\dkg-ca.pem"
max_body_bytes = 10485760
timeout_secs = 30
rate_limit_per_minute = 600
http2_upstream = true
no_upstream_auth = false
```

Tokens are intentionally not accepted from the TOML file.

## Health and metrics

```text
GET /health
GET /metrics
```

`/health` reports mode, upstream, TLS 1.3-only, KX groups, auth presence,
body/timeout/rate limits. `/metrics` exposes Prometheus-style counters for
requests, upstream groups, handshakes, auth/rate-limit failures, request and
response bytes, status classes and cumulative request duration. Neither
endpoint is proxied upstream.

## DKG V10 integration

```text
[agent / MCP server]
        |
        | HTTP, loopback
        v
[pqc-tls-proxy-connector]
        |
        | TLS 1.3 + X25519MLKEM768, certificate validation
        v
[remote DKG V10 node]
   POST /api/knowledge-assets
   POST /api/knowledge-assets/{name}/wm/write
   POST /api/knowledge-assets/{name}/wm/finalize
   POST /api/knowledge-assets/{name}/swm/share
   POST /api/knowledge-assets/{name}/vm/publish
```

The proxy forwards the DKG status codes, including `202` async jobs, `207`,
`409`, `413`, `429` and `503`. The caller must still follow the DKG job/recovery
contract; the proxy is not a publish orchestrator.

## Security properties and limits

- Loopback bind by default; no CONNECT, no absolute-form proxy, no arbitrary
  upstream.
- Incoming `Authorization`, `Host`, hop-by-hop headers and proxy headers are
  stripped; the upstream token is injected.
- Request body limit and upstream response body limit (default 10 MiB).
- Per-request timeout (default 30 s).
- Optional global token-bucket rate limit; `429 RATE_LIMITED` before upstream.
  Unauthenticated attempts use a separate per-client failure bucket and cannot
  exhaust the shared authenticated budget.
- Optional structured audit event per request; status/latency/byte metrics.
- Graceful shutdown drains active connections on both the plaintext and mTLS
  listeners for up to 30 seconds.
- Client token comparison is constant-time.
- Path allowlisting rejects dot segments and percent-encoded separators before
  forwarding.
- JSON request/response bodies are buffered with a configured byte limit.
  Oversized upstream responses return `502 UPSTREAM_RESPONSE_TOO_LARGE`.
  `text/event-stream` responses are passed through as a stream instead of being
  buffered; they are marked `X-PQC-STREAM: sse`. A downstream disconnect cancels
  the upstream stream. A slow-SSE timing test proves the first event is forwarded
  before upstream EOF, and a 64 MiB paused-reader soak proves the upstream is
  backpressured instead of fully buffered.
- TLS termination topology matters: if a CDN terminates TLS before the DKG
  origin, the CDN-to-origin leg is not protected by this proxy.

## Tests

```powershell
cargo test

# explicit soak (not part of the default suite)
$env:PQC_PROXY_SOAK_SECS = "60"
$env:PQC_PROXY_SOAK_WORKERS = "4"
cargo test --test tls_policy soak_proxy_requests -- --ignored
```

The integration suite generates a private CA/leaf certificate and runs real
TLS 1.3 servers, covering:

- strict hybrid upstream success and auth injection;
- POST body forwarding to a DKG lifecycle route;
- upstream `409` status/body preservation;
- DKG async `202` submit and publisher job-status round-trip;
- strict rejection of an X25519-only upstream with `PQC_HANDSHAKE_REQUIRED`;
- legacy mode allowing X25519 with `LEGACY_ECC_ONLY`;
- health reporting;
- client token enforcement;
- path allowlisting;
- oversized request body rejection;
- matching and mismatching SPKI certificate pins;
- untrusted certificate mapping to `UPSTREAM_CERT_INVALID`;
- acceptance of a generated ML-DSA-65 certificate under `--require-pqc-cert`;
- rejection of a classical certificate under `--require-pqc-cert`;
- explicit loopback plaintext dev mode with a loud warning header;
- mTLS client certificate acceptance and anonymous-client rejection;
- revoked client certificate rejection via a CA-signed CRL;
- CRL hot reload without restart, preserving a still-valid client certificate;
- global rate limit returning `429 RATE_LIMITED` and its metric increment;
- per-client rate limit returning `429 CLIENT_RATE_LIMITED` independently;
- HTTP/2 ALPN negotiation against a local h2 TLS upstream and `X-PQC-HTTP: h2`;
- SSE pass-through with `X-PQC-STREAM: sse` and its metric;
- slow-SSE timing proving events are forwarded without waiting for upstream EOF;
- a 64 MiB paused-reader soak proving upstream backpressure instead of buffering;
- 32 concurrent requests with status-class metric assertions;
- an opt-in soak run (`PQC_PROXY_SOAK_SECS`, default 30; `PQC_PROXY_SOAK_WORKERS`,
  default 4) with a status-metric consistency check.

## Non-goals

- No PQC signing of Knowledge Assets; use `pqc-dkg-signer`.
- No DKG MCP tool reimplementation.
- No on-chain verification or wallet keys.
- No claim that hybrid KEX equals full post-quantum TLS authentication.
