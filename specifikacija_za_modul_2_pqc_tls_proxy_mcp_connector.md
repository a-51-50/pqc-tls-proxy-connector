# SPEC: `pqc-tls-proxy-connector` — Fail-Closed Hibridni TLS 1.3 & DKG Konektor

## 1. Svrha modula
Lagani lokalni proxy servis i konektor koji stoji između aplikacija (ili AI agenata preko HTTP/MCP-a) i udaljenih OriginTrail DKG čvorova / API gateway-a.
Rešava dva problema odjednom:
1. Štiti saobraćaj od *Harvest Now, Decrypt Later* napada forsiranjem hibridnog TLS 1.3 (`X25519MLKEM768`).
2. Automatski ubacuje i proverava PQC potpise (koristeći `pqc-dkg-signer`) pri slanju i čitanju *Knowledge Assets* zapisa.

## 2. Tehnički stek
* **Jezik:** Rust (Edition 2021)
* **Mreža i HTTP:** `tokio`, `axum`, `reqwest` ili `hyper` + `hyper-util`
* **TLS:** `rustls` (sa `aws-lc-rs` crypto providerom koji nativno podržava `X25519MLKEM768` hibridni KEM)
* **Interna zavisnost:** `pqc-dkg-signer` (iz workspace-a)
* **Konfiguracija:** `clap` (CLI argumenti) + `serde` (TOML/JSON config)

## 3. Arhitektura toka podataka
```text
[AI Agent / DKG Klijent]
        |  (Lokalni HTTP: 127.0.0.1:8900)
        v
[pqc-tls-proxy-connector]
   1. Na POST /dkg/publish -> poziva `pqc-dkg-signer::sign_knowledge_asset()`
   2. Otvara TLS 1.3 konekciju sa forsiranim `X25519MLKEM768`
   3. Proverava dogovorenu grupu (Key Exchange Group) pre slanja tela zahteva
   4. Na GET /dkg/get -> poziva `pqc-dkg-signer::verify_knowledge_asset()` i dodaje HTTP header `X-PQC-Verification-Status`
        |  (TLS 1.3 + X25519MLKEM768)
        v
[Udaljeni DKG Gateway / Cloudflare / PQC Endpoint]
```

## 4. Ključne funkcionalnosti
1. **Strict PQC TLS Policy (Fail-Closed):**
   * Proxy konfiguriše `rustls::ClientConfig` sa prioritetom za `X25519MLKEM768`.
   * Ako udaljeni server ne podrži PQC hibridnu razmenu ključeva, konektor **odbija konekciju** (HTTP `502 Bad Gateway` sa jasnom JSON greškom `PQC_HANDSHAKE_REQUIRED`).
   * Samo ako je proxy pokrenut sa `--allow-legacy-tls` (za rad sa starim DKG čvorovima tokom tranzicije), propušta vezu i dodaje upozoravajući header `X-PQC-Transport-Warning: LEGACY_ECC_ONLY`.
2. **Automatsko potpisivanje i verifikacija:**
   * `POST /proxy/publish`: Prima JSON-LD, potpisuje ga lokalnim `HybridKeypair` ključem, prosleđuje na upstream DKG endpoint.
   * `GET /proxy/get`: Povlači zapis sa upstream-a, verifikuje `pqcProof` i u odgovoru vraća status verifikacije. Ako je uključen `--require-pqc-signature`, odbija nepotpisane ili neispravne zapise (HTTP `422 Unprocessable Entity`).
3. **Health & Metrics Endpoint (`GET /health`):**
   * Vraća JSON sa trenutnim režimom rada (`strict_tls`, `require_pqc_sig`, `active_profile`).

## 5. Obavezni testovi
* Mock TLS server sa samo klasičnim `X25519` -> proxy u default režimu **mora** da odbije konekciju.
* Mock TLS server sa `X25519MLKEM768` -> proxy uspešno prosleđuje zahtev i potpisuje payload.
* Test za `GET /proxy/get` sa kompromitovanim `pqcProof` -> vraća `422` u strogom režimu.