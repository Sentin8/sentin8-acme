# Design Doc: Sentin8:Acme - Internal ACME Certificate Authority Service
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](../LICENSE)
[![Docs](https://img.shields.io/badge/docs/read-3aa757.svg)](https://sentin8.dev/docs/services/acme)
[![Website](https://img.shields.io/badge/website-sentin8.dev-1a73e8.svg)](https://sentin8.dev)

## 1. Summary

Sentin8:Acme is the platform's internal ACME (RFC 8555) certificate
authority. It generates and holds a two-tier CA hierarchy (Root →
Intermediate), issues TLS server certificates for every Sentin8 domain
(including localhost and internal hostnames no public CA can sign),
installs its Root CA into the OS and Chromium/NSS trust stores, and
mints RFC 8705 mTLS client certificates for M2M workloads. For external
domains it proxies orders to a public ACME provider. Mint endpoints are
admission-controlled (ACME-PREF): a saturated storm answers a clear
`503 + Retry-After` instead of silently timing out callers.

## 2. Motivation

- **Post-quantum TLS needs its own authority.** The platform's TLS stack
  (X25519MLKEM768 / ML-DSA-65) is exclusive - no classical fallback -
  so certificates must come from a platform-controlled CA, not a public
  CA whose ecosystem lags the cipher suite requirements.
- **Internal hostnames cannot be publicly signed.** `{service}.{env}.
  {org}.{tld}` domains, `.local` names, and private IPs are unsignable
  by public CAs; the platform needs an authority that trusts them
  everywhere automatically (OS trust store + NSS for Chromium).
- **Certificate-bound M2M identity.** M2M tokens are certificate-bound
  by default (RFC 8705 `cnf`). Every workload needs a client certificate
  at first boot - including the first-boot chicken-and-egg case where
  the workload holds neither a certificate nor a token.
- **One issuer for everything.** Server leafs (HTTPS), client leafs
  (mTLS identity), and the trust anchor all come from one service, one
  CA, one admin surface.
- **Overload must be loud, not lethal.** A fleet-wide cold start makes
  every service re-dial acme at once; an unbounded mint path let callers
  time out silently while its own duties starved - the shed (bounded
  mint queue, `503 + Retry-After`) makes the saturation deterministic
  and self-draining (`DESIGN.md` §6.1).

## 3. Architecture & High-Level Design

```mermaid
graph TD
    subgraph Boot
        A[AcmeConfig from env] --> B[CaHierarchy ensure]
        B --> C[Trust-store install OS + NSS]
        C --> D[PostgreSQL pool + version check]
        D --> E[Self-issue bootstrap cert for acme hostname]
        E --> F[Shield boot_full - ONE shared engine]
        F --> G[Sentin8Tls serve HTTPS]
    end

    subgraph ACME protocol RFC 8555
        H[Directory /acme/directory] --> I[New-Nonce /acme/new-nonce]
        I --> J[New-Account /acme/new-account]
        J --> K[New-Order /acme/new-order]
        K --> L[Authz + Challenge http-01]
        L --> M[Finalize /acme/order/id/finalize]
        M --> N[Cert download /acme/cert/id]
        N --> O[Revoke /acme/revoke-cert]
    end

    subgraph Issuance channels
        P[Bootstrap enrollment header] --> R[POST /v1/client-cert]
        Q[Bearer sub == service_name] --> R
        S[Issue scope operator/enroll] --> R
        R --> T[Combined PEM leaf chain + key returned ONCE]
    end

    subgraph Storage
        L[(PostgreSQL inbox outbox)]
        FS[(Data dir CA / orders / certs)]
    end
    K --> FS
    M --> FS
    T --> FS
    J --> L
```

- **Boot chain-of-trust.** The acme service signs its own hostname's
  bootstrap certificate at startup with the CA it just loaded - no ACME
  fetch is needed for its own TLS endpoint. Other services then fetch
  their certificates from acme over HTTPS (Sentin8:TLS round-robin).
- **Domain classification.** Orders classify as **local** or **external** by a
  pure, offline rule (never DNS): builtin local forms (`localhost`,
  `*.localhost`, `*.local`, private/loopback IP literals) plus every suffix
  in `SENTIN8_ACME_LOCAL_DOMAINS` (e.g. `local.sentin8.dev,local.ibank.dev`).
  Mixed orders are rejected. Local orders are signed directly by the
  Intermediate CA with HTTP-01 short-circuited (the challenge target is the
  platform's own network); external orders are relayed to the upstream ACME
  provider only when proxy mode is enabled AND the identifier is declared
  `external` in the published exposure map - anything else external is
  rejected (the platform CA never signs an unproven public name, and no
  name is ever relayed by fallthrough). Every upstream order additionally
  passes the outbound issuance budget `3`/hostname/24h,
  `30`/hour, `40`/week, all configurable and all below Let's Encrypt's own
  limits, so a retry storm cannot drain the shared 50-per-registered-domain
  weekly allowance.
- **Certificate tiers - the browser-edge boundary.** Public
  trust is needed only where an UNMANAGED browser terminates the handshake -
  a browser population that cannot be enrolled into the platform root:
  tenant OP surfaces, per-app BFFs, tenant admin UIs, storefronts. The
  platform's own admin plane (`dash.ops.sys.*`, operator-browsed) stays
  platform-signed - acme already plants the platform root into the
  operator's OS + NSS trust stores. Everything else (the internal service
  plane, mTLS workload pairs, the infra plane) trusts the platform CA by
  construction, so it stays platform-signed and zero-cost. The public cert
  count per environment is fixed by the browser surface, independent of
  how many services or verticals are enrolled.
- **Upstream relay is a real RFC 8555 client.** External orders ride an
  ES256 account (key persisted in acme's data dir), JWS-signed requests
  with fresh nonces, a real rcgen CSR at finalize, and HTTP-01 challenge
  tokens served through the proxy's :80 listener
  (`SENTIN8_PROXY_HTTP_PORT`) so the upstream can validate control.
  Wildcard identifiers route to the DNS-01 challenge instead
   the `_acme-challenge` TXT record publishes and clears
  through a DNS provider API profile (`SENTIN8_ACME_DNS_PROVIDER`,
  `SENTIN8_ACME_DNS_API_TOKEN`, `SENTIN8_ACME_DNS_ZONE` - a wildcard
  order without a provider is rejected fail-closed, never relayed). The
  upstream certificate chain is cached locally like any other issued cert.
- **Admission channels for client certificates** (each independently
  authenticated):
  1. **Bootstrap enrollment** - the workload presents the
     `X-Sentin8-Bootstrap-Enrollment` secret that captain brokered to
     both the workload and acme at spawn time. Verified locally (no
     auth round-trip - breaks the first-boot chicken-and-egg),
     time-boxed, and scoped to `m2m-*` client certs only.
  2. **Self-issuance** - the caller presents a Sentin8:Auth bearer whose
     `sub` equals the requested `service_name` (a workload re-issuing
     its own identity).
  3. **Enroll/operator** - the bearer carries
     `sentin8:acme:clientcert:issue` (the platform vocabulary scope; the
     enroll path provisions any declared workload's initial certificate).
- **Admin surface** - SDUI pages (overview, certificates, settings) plus
  the shared Shield policy-admin API and Policy Studio aliases, all
  Shield-gated.

## 4. Key Traits and Data Structures

- **`AcmeConfig`** - runtime configuration from `SENTIN8_ACME_*` env vars:
  port, data dir, validity periods (root 3650d, intermediate 1825d,
  leaf 90d defaults), trust-store install flag, upstream provider URL,
  database/bus/valkey URLs, and the Auth verification client.
- **`CaHierarchy`** - the loaded-or-generated CA: Root (`rcgen::Certificate`
  + key) and Intermediate (`rcgen::Certificate` + key), plus the on-disk
  PEM bytes of both. The rcgen objects are *reconstructions* used only as
  issuers when signing; the stored PEM bytes carry the real signatures and
  are what gets served or installed. Subject names are mode-derived
  (`ca_subject_common_names()`): `CN=Sentin8 {Mode} Root CA` for
  the root (no OU, per the CABF root profile) and
  `CN=Sentin8 {Mode} Intermediate CA, OU=Sentin8:ACME` for the
  intermediate - one name per CA family (`pq` / `edge`), shared by the
  classical and PQ mint paths.
- **`AppState`** - config, CA family pair (`edge` + `pq`), issuer base
  URL, in-memory nonce store (`RwLock<HashMap>`), DB pool, Shield engine,
  and the shared Shield policy-admin state.
- **`OrderRecord` / `AuthorizationRecord` / `ChallengeRecord` /
  `AccountRecord`** - the RFC 8555 protocol objects, persisted as JSON
  files in the data directory.
- **`ClientCertRequest`** - `service_name` (must equal the caller's
  token `sub`, self-issuance only) + validity days (default 365,
  clamped 1-3650).

## 5. Rationale, Trade-offs, and Alternatives

- **Two-tier CA (Root + Intermediate).** The Root stays offline-grade
  (10-year validity) while the Intermediate signs leafs, so leaf
  validity policy (90 days) and intermediate rotation never touch the
  trust anchor. A single-tier CA would force re-trusting every browser
  and OS store whenever issuance policy changed.
- **Offline infra mint (`--ensure-infra-tls`).** The same CA that mints
  runtime identity also mints the INFRASTRUCTURE identities offline -
  the Valkey + PostgreSQL TLS server leafs and the fixed plane client
  pairs (valkey control/admin/registry-writer, postgres-ops), plus the
  TLS-only `pg_hba.conf`/`pg_ident.conf` seeds (group DESIGN.md §3.1,
  §3.2). `make infra-tls` runs this mode before `make infra-up`: the
  TLS-only data planes cannot boot without their server leaves, and the
  operator identities must exist before the first enroll. The infra plane
  is internal, so it mints from the `pq` family **always** - independent of
  `SENTIN8_TLS_PQ_MODE` - and a still-valid leaf of the wrong signature
  family is re-minted, never reused (DESIGN.md §4.1d).
- **Two families, one per plane (`pq` / `edge`).** Internal identities
  (service hostnames, workload mTLS pairs, infra pairs, ACME's own `-tls`
  pair) are always ML-DSA-65-signed (PQ family); browser-reached names and
  the upstream relay are ECDSA (edge family), because Chromium on this
  build cannot verify an ML-DSA chain. Both hierarchies are always ensured
  and both roots are published in the platform CA bundle
  (`family_for` is the single dispatch, DESIGN.md §4.1d).
- **Offline CA mint (`--ensure-ca`).** The binary also serves
  as the operator's CA-plane CLI: `make ca-tls` (or
  `sentin8-acme --ensure-ca --modes=classical,hybrid,exclusive`)
  pre-stages the root + intermediate for every PQ mode in one shot.
  CA stores are per-mode directory scoped, so multi-mode ensure
  is safe; `--ensure-infra-tls` stays active-mode only (the infra leafs
  are singletons at fixed paths).
- **System trust install (`scripts/ca-trust.sh`).** Publishes
  the platform CA into the OS and NSS trust stores: the root AND the
  intermediate, for all three families (`install`, or `install <mode>` for
  one), with `status` and `uninstall` alongside. The boot-time install
  (`SENTIN8_ACME_INSTALL_TRUST_STORE`) covers only the ACTIVE family's
  root and never the intermediate, which leaves a system verifier unable
  to build leaf -> intermediate -> root. Every anchor filename carries its
  family (`sentin8-classical-root-ca.crt`, ...) because the three CAs are
  unrelated authorities - an unnamespaced anchor cannot be told apart
  across postures, and the script removes the legacy unnamespaced names.
  Each certificate gets its own file: the published `acme-ca/root-ca.crt`
  is a two-cert bundle and Debian's `update-ca-certificates` does not
  split bundles.
- **Certificate workload binding repair (`scripts/backfill-cert-workload.sh`).**
  Every certificate record carries `workload`: reuse is scoped by it and
  `GET /acme/cert/{id}` requires the caller's `m2m-{workload}` certificate to
  equal it. Records minted before the binding existed carry none, so they can be
  neither downloaded nor reused; the upstream relay and the renewal sweep now
  write the field (and the sweep skips a legacy record rather than re-issuing
  another unattributable leaf). The script repairs records already on disk from
  EVIDENCE ONLY - the order record that produced the leaf or the durable
  `acme.outbox` order event - never from the hostname (the ingress bridge and
  the owning service's own TLS identity are both entitled to one name, so a
  guessed attribution would let the wrong workload download a private key). A
  record with no evidence keeps the empty binding (fail closed): its leaf
  serves its remaining validity and the on-demand path mints a fresh bound leaf.
  Dry run by default; `--apply` writes; idempotent.
- **Reconstructed rcgen issuers + stored PEM bytes.** rcgen cannot
  re-sign an existing certificate, so loading reconstructs
  `Certificate` objects for signing - which are self-signed and MUST
  NOT be served. The on-disk PEM bytes are the single source of truth
  for serving; this split is load-bearing (`intermediate_ca_pem()`
  returns the stored bytes, never the reconstruction's output).
- **Bootstrap enrollment channel.** A first-boot workload holds no cert
  and no token - the exact cycle cert-bound M2M would otherwise create.
  Captain brokers the enrollment secret to both the workload and acme at
  spawn; acme verifies the claim against the CURRENT sealed record read
  fresh from disk per request (not the process's stale env copy), so
  mid-boot record regeneration never strands a bearer-less caller. On
  multi-host fleets (captain DESIGN §11.2) a local-record miss
  falls back to the fleet-published records (`captain:enrollment:{ip}` -
  every captain re-publishes its current sealed record each monitor
  tick, 120s TTL), so a workload spawned on a provisioned machine mints
  against the fleet-singleton acme on the base machine. The channel is
  scoped to `m2m-*` client certs only (never TLS server leafs) and
  logged at warn for audit visibility.
- **Freshness anchored on the record's timestamp, not the caller's.**
  The caller's timestamp is its spawn-time copy; checking it would reject
  first-boot workloads spawned well before acme validates. The secret
  equality is the real possession proof.
- **File-backed ACME objects (orders, authzs, accounts).** ACME state is
  small, local, and operational (not tenant data); the filesystem keeps
  the protocol implementation simple and audit-friendly. A DB-backed
  store would add RLS and connection overhead for no isolation benefit -
  the CA is a system-scope singleton.
- **HTTP-01 only, with local short-circuit.** HTTP-01 works for every
  internal hostname (the challenge target is the platform's own
  network); DNS-01 would require zone control acme doesn't have.
  Local-domain short-circuit avoids a pointless self-fetch during
  issuance.
- **Combined cert+key download.** Locally-issued certificates are served
  as one PEM artifact (chain + key) because the TLS layer builds its
  `ServerConfig` from both; upstream certificates return cert-only (the
  key never leaves the requester).
- **Combined PEM returned once for client certs.** The private key is
  never persisted server-side - the caller persists it in its own
  credential cache. The certificate (without key) is recorded so the
  admin UI can list and revoke it.
- **Shared Shield engine, constructed once.** The boot path loads ONE
  policy engine and `AppState` shares the same `Arc`; a second engine
  would hold an empty cache and deny fail-closed on every admin request.
  The enforced scope-mirror policy set over LIVE effective scopes is the
  only gate for admin UI paths.
- **Rejected: per-service self-hosted CAs.** Every service would need
  its own trust anchor distribution, rotation, and revocation story;
  centralized issuance keeps one root, one fingerprint, one revocation
  surface.

## 6. Internal Implementation & Invariants (Private Design)

- **Invariants:**
  - The Intermediate CA MUST always be served from the stored PEM bytes
    (signed by Root); the rcgen reconstruction would break every
    client-side chain verification.
  - CA subjects are mode-namespaced the root CN carries the
    mint mode and NO OU (CABF BR 7.1.2.10.2); the intermediate CN
    carries the mint mode plus `OU=Sentin8:ACME`. Two distinct CA
    certificates never share one subject.
  - The bootstrap-enrollment channel may mint ONLY client certificates
    (`m2m-*` CN prefix) - never TLS server leafs; the CN prefix is the
    scope boundary.
  - `service_name` must match `^[A-Za-z0-9_:-]+$` and equal the bearer's
    `sub` unless the caller carries the issuance scope.
  - Nonces are single-use, in-memory, time-stamped (RFC 8555 §6.5
    replay protection); the store is per-process (acceptable because
    ACME clients re-fetch nonces per request to the same replica).
  - Order authorization is single-identifier (the first identifier
    drives the authz/challenge pair); finalize extracts all DNS
    identifiers into the SAN list.
  - Client-cert keys are never persisted server-side; only the
    certificate + metadata (domain, kind `client`, expiry, revoked) are.
  - Events (`sentin8:acme:account:created`, `order:created`,
    `order:finalized`, `clientcert:issued`, `certificate:revoked`) go
    through the LOCAL outbox path - the service's own `acme.outbox`
    table (same-transaction system-env context, then the post-commit
    relay pushes to Bus's produce API with the `sentin8:acme`
    producer M2M workload; no cross-schema grants),
    `DESIGN.md` §3.
  - Mint endpoints share ONE bounded admission queue - when the queue
    is full, the acme answers `503 Service Busy` + `Retry-After: 30`
    (the fetcher's backoff window) instead of accepting work it cannot
    complete before the caller's request timeout. Health, CA downloads,
    and cert downloads are never shed.
- **Trust-store installation is best-effort.** OS store + NSS
  (certdb/NSS profile scan) both warn-and-continue on failure - browsers
  keep working via the served intermediate; the intermediate is also
  installed into NSS because some Chromium versions don't use the
  handshake intermediate for trust-building.
- **Bounded inventory.** The admin certificates listing returns the
  newest 500 entries (mtime-descending) - the directory is append-only
  and would otherwise ship megabytes and stall the SDUI DataTable. Older
  certificates stay revocable by id.
- **Boot order matters.** CA → trust store → DB pool + version check →
  bootstrap cert → Shield boot_full → TLS serve. PostgreSQL 18+ is
  enforced; the DCR-registered OAuth database client is detected and
  logged.

## 7. Unresolved Questions / Future Designs

- Revocation marks metadata and announces the event; the event
  (`sentin8:acme:certificate:revoked`) already carries revocation visibility
  to consumers.
- ACME account key-pair verification (JWS-signed requests per RFC 8555)
  verifies the JWS embedded key thumbprint against the account's stored public
  key.
- Upstream (public ACME) mode is scoped to `dns-01` only (the platform owns
  the managed zone's TXT records); the challenge relay stays a skeleton.
- Certificate auto-renewal delegates per certificate via the cron design's
  registration pattern.

---

**Architecture & Design:** sentin8:acme and its underlying concepts were designed by [Hamid Jahanzad](https://www.linkedin.com/in/hamidjahanzad/).
