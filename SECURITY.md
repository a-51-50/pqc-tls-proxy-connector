# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Reporting a vulnerability

Use the repository's **Security → Report a vulnerability** flow (GitHub private
security advisory). Do not open a public issue for an exploitable bug.

Include the affected route/flag, expected vs observed TLS or HTTP behaviour,
and redacted configuration. Never include a live bearer token, client token or
private key.

## Security properties

- Strict mode offers only TLS 1.3 with `X25519MLKEM768`; it cannot fall back to
  a classical key-exchange group.
- Session resumption and 0-RTT are disabled in the rustls configuration.
- `--require-pqc-cert` checks both the leaf certificate signature algorithm and
  the SPKI algorithm for ML-DSA.
- Optional SPKI pinning compares the SHA-256 of the upstream SubjectPublicKeyInfo.
- Authentication headers from clients are stripped; the proxy injects the DKG
  bearer token from its environment.
- The optional mTLS listener requires a client certificate chaining to the
  operator CA; client identity is the SHA-256 of the leaf certificate.
- `--client-crl` rejects revoked client certificates using a CA-signed CRL
  bundle.
- `--client-material-reload-secs` re-reads the client CA/CRL on handshakes and
  fails closed if the new material cannot be parsed or built.
- The per-client token bucket is keyed by certificate fingerprint or peer IP.
- Only `/api` paths are forwarded, request/response bodies are bounded, and
  upstream failures map to stable fail-closed error codes.
- The loopback plaintext upstream mode is explicit, dev-only and reported as
  `plaintext_dev` in `/health`.

## Known limitations

- `--allow-plaintext-upstream` must not be used across a network or with a
  production DKG node.
- HTTP/2 and SSE pass-through are implemented, including a slow-SSE timing
  test. A sustained SSE backpressure soak is not covered.
- Hot reload keeps the startup CA subject hints; a CA subject change needs a
  restart even though CRL rotation and same-subject CA renewal are picked up.
- The global rate limiter is process-wide, not per client identity.
- Health/metrics expose operational metadata; bind the listener to loopback or
  a trusted interface.
- The proxy is a transport component. It does not verify PQC seal signatures or
  DKG authorship; those checks belong to `pqc-dkg-signer`.
- No FIPS 140-3 module validation is claimed.

## Response

Best effort for a research project: acknowledgement within 5 business days,
triage within 10, and a fix or mitigation plan when the report is reproducible.
