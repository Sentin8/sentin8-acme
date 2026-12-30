// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Acme
// SPDX-License-Identifier: Apache-2.0

//! Infrastructure TLS materialization (sentin8 group DESIGN.md §3.1, §3.2).
//!
//! The Valkey data plane authenticates by certificate - TLS listener with
//! `tls-auth-clients yes`, the client cert's CN mapping to the ACL user of
//! the same name. The SERVER half of that channel needs a leaf certificate
//! minted from the platform CA BEFORE Valkey starts, and the local control
//! path (captain's UDS/loopback operations and dev tooling) needs its own
//! client pair because the TLS listener has no plaintext fallback.
//!
//! The PostgreSQL plane (§3.2) runs the same model: a TLS server leaf for
//! PostgreSQL itself, a TLS-only `pg_hba.conf` (hostssl + `cert` auth - no
//! plaintext listener, no passwords), and an operator client pair
//! (`m2m-postgres-ops`) mapped to the DDL superuser role through the
//! identity map. The per-workload rows of that map are appended by
//! `vertical enroll` - registration-driven, zero core vertical knowledge.
//!
//! All are minted here, offline: `--ensure-infra-tls` loads the existing
//! CA hierarchy (`CaHierarchy::ensure` - no network, no database) and
//! writes the material into the shared secrets tree. Idempotent - a fresh
//! mint happens only when the material is missing or expiring, so `make
//! infra-up` can run it unconditionally.
//!
//! Boot order (target state, no phases):
//! `make infra-tls` (this mode) → `make infra-up` (Valkey + PostgreSQL
//! start TLS-only) → `make start` (fleet; services already hold m2m pairs
//! minted at enrollment).

use std::path::{Path, PathBuf};

use crate::ca::CaFamily;
use crate::config::AcmeConfig;

/// Ensure the CA hierarchy (root + intermediate) for each requested mode
/// - the `--ensure-ca` operator surface. Default is the
/// ACTIVE mode; `--modes=classical,hybrid,exclusive` pre-stages every
/// family in one shot. Multi-mode is safe because CA material is
/// per-mode directory scoped one mode's ensure never touches
/// another's store. Idempotent per mode (`CaFamily::ensure_mode` is
/// load-if-exists, else mint). Offline: no network, no database, no
/// trust-store install (the running acme service owns that at boot).
///
/// Returns one `(mode, root_cert_path, intermediate_cert_path, minted?)`
/// per requested mode, in request order.
pub fn ensure_ca(
    config: &AcmeConfig,
    modes: &[String],
) -> Result<Vec<(String, PathBuf, PathBuf, bool)>, String> {
    // The DEFAULT is the active mode - the same resolution every mint
    // site applies (pq_mode()). An empty list reaches here only via the
    // default flag value, never a user's explicit empty string.
    let modes: Vec<String> = if modes.is_empty() {
        vec![sentin8::config::pq_mode()]
    } else {
        modes.to_vec()
    };
    let mut out = Vec::new();
    for mode in &modes {
        // The ensure is per-mode; the minted? answer compares the
        // mode dir BEFORE the ensure (absent root cert = fresh mint).
        let scoped = scope_config_to_mode(config, mode)?;
        let fresh = !scoped.root_ca_cert_path().exists();
        // `ensure_mode` validates the mode word again - a typo in
        // `--modes` fails loudly, never silently minting into a
        // wrong-named directory.
        CaFamily::ensure_mode(config, mode)?;
        out.push((
            mode.clone(),
            scoped.root_ca_cert_path(),
            scoped.intermediate_ca_cert_path(),
            fresh,
        ));
    }
    Ok(out)
}

/// Scope an offline config to a NAMED mode: the same data-dir derivation
/// `offline_config` applies, with the mode word from the caller (not the
/// process env). Errors on an unknown mode word - a typo in `--modes`
/// must fail loudly, never silently mint into a wrong-named directory.
fn scope_config_to_mode(config: &AcmeConfig, mode: &str) -> Result<AcmeConfig, String> {
    match mode {
        "classical" | "hybrid" | "exclusive" => {}
        other => {
            return Err(format!(
                "unknown PQ mode '{other}' (expected classical, hybrid, or exclusive)"
            ))
        }
    }
    let mut scoped = config.clone();
    let base = std::env::var("SENTIN8_ACME_DATA_DIR")
        .unwrap_or_else(|_| sentin8::config::tls_dir());
    scoped.data_dir = std::path::PathBuf::from(format!(
        "{}/{mode}",
        base.trim_end_matches('/')
    ));
    Ok(scoped)
}

/// Minimal offline config for the mint: only the CA-material fields matter
/// (data_dir + day windows). The fleet-only fields (captain-assigned port,
/// DB/Valkey/auth URLs) are inert placeholders - this mode touches no
/// network and no database, so they are never read.
pub fn offline_config() -> AcmeConfig {
    // same per-mode derivation as AcmeConfig::from_env - the
    // offline (infra-tls) mint MUST target the same mode dir the running
    // service reads, or the infra leaves and the service leaves would
    // diverge between stores.
    let data_dir = {
        let base = std::env::var("SENTIN8_ACME_DATA_DIR")
            .unwrap_or_else(|_| sentin8::config::tls_dir());
        sentin8::config::acme_data_dir_mode(&base)
    };
    AcmeConfig {
        port: 0,
        data_dir: PathBuf::from(data_dir),
        root_ca_days: 3650,
        intermediate_ca_days: 1825,
        leaf_cert_days: std::env::var("SENTIN8_ACME_LEAF_CERT_DAYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(90),
        install_trust_store: false,
        sentin8_domain: std::env::var("SENTIN8_DOMAIN").unwrap_or_else(|_| "local.sentin8.dev".into()),
        upstream_directory_url: String::new(),
        upstream_contact: String::new(),
        upstream_ca_pem: String::new(),
        force_internal: false,
        budget: crate::budget::Budget::default(),
        dns_provider: String::new(),
        dns_api_token: String::new(),
        dns_zone: String::new(),
        dns_api_base: String::new(),
        database_url: String::new(),
        sentin8_bus_url: String::new(),
        stream_family: String::new(),
        valkey_url: String::new(),
        sentin8_auth_url: String::new(),
        auth_client: sentin8::auth::client::Client::new(sentin8::auth::client::ClientOptions {
            base_url: String::new(),
            ..Default::default()
        }),
    }
}

/// Directory holding the infra TLS material (server leaf + control pair).
/// Lives under the secrets tree next to the m2m identity dir - the same
/// `{state_dir}/secrets` the operator already owns.
fn infra_tls_dir() -> PathBuf {
    Path::new(&sentin8::config::secrets_dir()).join("infra-tls")
}

/// The certificate renewal window - re-mint when the leaf expires within
/// this many days. Same hygiene the m2m load path applies to workload
/// pairs: an infra leaf that dies silently bricks every TLS handshake,
/// so the mint step never lets one run to expiry.
const RENEWAL_WINDOW_DAYS: i64 = 14;

/// Mint (or confirm) the infra TLS material: the Valkey server leaf
/// (`valkey-server.crt`/`.key`, CN `infra-valkey`, SANs localhost +
/// loopback IPs so local `valkeys://localhost:6379` handshakes complete)
/// and the local control client pair (`valkey-control.crt`/`.key`,
/// CN `m2m-valkey-control` - matches the enroll-provisioned ACL user of
/// that name: read-only infra keys, no `m2m:*` writes).
///
/// # Errors
/// Returns the CA signing error verbatim when a fresh mint fails - a
/// partial material set is a defect, not a degraded mode.
pub fn ensure_infra_tls(
    config: &AcmeConfig,
    mint_workloads: &[String],
    extra_server_sans: &[String],
) -> Result<EnsureReport, String> {
    let dir = infra_tls_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    // The server-leaf SAN list: the loopback defaults (single-machine
    // plane - the operator DSNs dial localhost) plus the operator-declared
    // extras (the core appliance's compose service names - group DESIGN.md
    // §3.3). Deduped, order-stable.
    let mut server_sans: Vec<String> = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    for san in extra_server_sans {
        if !server_sans.contains(san) {
            server_sans.push(san.clone());
        }
    }
    // Publish the PUBLIC CA chain next to the material - compose mounts it
    // read-only into the Valkey container (`tls-ca-cert-file`). Both sides
    // need it: the server verifies client certs against it, and workload
    // clients trust the server leaf with it. The chain (root + intermediate)
    // is required - Acme leaves are signed by the INTERMEDIATE, so a
    // root-only file cannot chain them. The copy lives under the secrets
    // tree so the container never sees the Acme data dir (which holds the
    // CA PRIVATE keys).
    let ca_dir = dir
        .parent()
        .map(|p| p.join("acme-ca"))
        .unwrap_or_else(|| dir.join("acme-ca"));
    std::fs::create_dir_all(&ca_dir).map_err(|e| format!("create {}: {e}", ca_dir.display()))?;
    // ENSURE THE CA HIERARCHY FIRST the per-mode data dir starts
    // empty on a fresh tree - the ensure mints the root + intermediate when
    // absent and returns them loaded. Without this the raw reads below fail
    // before any leaf mint path can run (the chicken-and-egg of the per-mode
    // split: the CLI pre-mint runs BEFORE the acme service ever boots).
    //
    // The infra plane is internal, so it ALWAYS mints from the PQ family
    // (DESIGN §4.1d) - independent of SENTIN8_TLS_PQ_MODE. The Rust client
    // plane presents ML-DSA keys and verifies ML-DSA chains (sqlx
    // native-tls / OpenSSL 3.5.x; the rustls surfaces run the platform PQ
    // provider).
    let pq_config = config.for_store_mode(crate::ca::Family::Pq.store_mode())?;
    let pq_family =
        crate::ca::CaFamily::ensure_family(&pq_config, crate::ca::Family::Pq)?;
    let edge_config = config.for_store_mode(crate::ca::Family::Edge.store_mode())?;
    let edge_family =
        crate::ca::CaFamily::ensure_family(&edge_config, crate::ca::Family::Edge)?;
    // Publish BOTH roots + intermediates in one bundle (DESIGN §4.1d): any
    // verifier that trusts the bundle chains a leaf of either family.
    let mut bundle = pq_family.ca_chain_pem_for_config(&pq_config)?;
    bundle.extend_from_slice(&edge_family.ca_chain_pem_for_config(&edge_config)?);
    std::fs::write(ca_dir.join("root-ca.crt"), bundle)
        .map_err(|e| format!("publish CA chain: {e}"))?;
    // The per-leaf helpers below run against the PQ-scoped config so the
    // reuse predicate compares against the PQ intermediate.
    let config = &pq_config;
    let report = EnsureReport {
        server_cert: ensure_leaf(
            config,
            &dir,
            "valkey-server",
            "infra-valkey",
            &server_sans,
        )?,
        control_cert: ensure_client_leaf(config, &dir, "valkey-control", "m2m-valkey-control")?,
        admin_cert: ensure_client_leaf(config, &dir, "valkey-admin", "m2m-valkey-admin")?,
        writer_cert: ensure_client_leaf(
            config,
            &dir,
            "valkey-registry-writer",
            "m2m-valkey-registry-writer",
        )?,
        // PostgreSQL certificate identity (group DESIGN.md §3.2): the TLS
        // server leaf (same profile as infra-valkey - SANs cover the
        // `localhost` hosts the service DSNs use) and the DDL/operator
        // identity. The ops pair is the valkey-admin analogue: bootstrap,
        // enroll, and dev tooling present it; the ident map (written below
        // the mint in `pg_ident.conf`) resolves its CN to the `sentin8`
        // superuser role.
        postgres_server_cert: ensure_leaf(
            config,
            &dir,
            "postgres-server",
            "infra-postgres",
            &server_sans,
        )?,
        postgres_ops_cert: ensure_client_leaf(config, &dir, "postgres-ops", "m2m-postgres-ops")?,
        // The TLS-only HBA + the identity map seed. Enroll appends the
        // per-workload rows to pg_ident.conf at registration time
        // (registration-driven - zero core vertical knowledge, §4.14);
        // this seed file carries the fixed operator mapping plus the map
        // header. PostgreSQL re-reads both files per connection, so rows
        // added later need no server reload.
        pg_hba_conf: ensure_pg_hba_conf(&dir)?,
        pg_ident_conf: ensure_pg_ident_conf(&dir)?,
        captain_cert: {
            // The supervisor's PRIMARY identity - minted into the m2m
            // identity dir with the same naming the SDK's factory reads
            // (colons → underscores). Fresh-boot deadlocks otherwise:
            // captain needs the pair to reach Valkey, needs acme to mint
            // it, and needs itself up to spawn acme. Offline mint here is
            // the bootstrap-order break (group DESIGN.md §3.1).
            let id_dir = m2m_identity_dir();
            ensure_client_leaf(config, &id_dir, "sentin8_captain", "m2m-sentin8:captain")?
        },
        conformance_suite_cert: ensure_leaf(
            config,
            &dir,
            "conformance-suite-server",
            "conformance-suite",
            // The OIDF rig's nginx ingress hostnames (auth DESIGN §9a.2
            // 1b): the suite's compose publishes :8443 under this public
            // dev-zone name (resolves 127.0.0.1), and the loopback forms
            // cover direct local probes.
            &[
                "localhost.emobix.co.uk".to_string(),
                "127.0.0.1".to_string(),
                "::1".to_string(),
            ],
        )?,
        minted_workloads: {
            // Optional operator-supplied pre-mint list - same rationale as
            // the captain identity above: a service whose FIRST Valkey
            // connection is a hard boot gate cannot wait for the runtime
            // mint loop to reach acme.
            let id_dir = m2m_identity_dir();
            let mut minted = Vec::new();
            for w in mint_workloads {
                let base = w.replace(['/', ':'], "_");
                let cn = format!("m2m-{w}");
                let (_, did) = ensure_client_leaf(config, &id_dir, &base, &cn)?;
                minted.push((w.clone(), did));
            }
            minted
        },
    };
    Ok(report)
}

/// Result of an `--ensure-infra-tls` run: what was minted vs. reused.
#[derive(Debug)]
pub struct EnsureReport {
    /// `(path, minted?)` for the Valkey server leaf.
    pub server_cert: (PathBuf, bool),
    /// `(path, minted?)` for the local control pair (read-only healthchecks).
    pub control_cert: (PathBuf, bool),
    /// `(path, minted?)` for the operator admin pair (enroll's ACL pass).
    pub admin_cert: (PathBuf, bool),
    /// `(path, minted?)` for the registry-writer pair - the ONLY identity
    /// with write rights on the `m2m:*` authorization record (the CLI's
    /// `publish_service`/`set_enabled` present it).
    pub writer_cert: (PathBuf, bool),
    /// `(path, minted?)` for the PostgreSQL TLS server leaf (CN
    /// `infra-postgres`; group DESIGN.md §3.2).
    pub postgres_server_cert: (PathBuf, bool),
    /// `(path, minted?)` for the PostgreSQL operator pair (CN
    /// `m2m-postgres-ops`, mapped to the `sentin8` DDL role).
    pub postgres_ops_cert: (PathBuf, bool),
    /// Path of the TLS-only `pg_hba.conf` seed (compose mounts it read-only).
    pub pg_hba_conf: PathBuf,
    /// Path of the `pg_ident.conf` seed (enroll appends workload rows).
    pub pg_ident_conf: PathBuf,
    /// `(path, minted?)` for the captain's PRIMARY Valkey identity -
    /// minted offline into the m2m identity dir to break the fresh-boot
    /// deadlock (captain cannot wait for acme: it spawns acme).
    pub captain_cert: (PathBuf, bool),
    /// `(path, minted?)` for the OIDF conformance suite's nginx ingress
    /// leaf (CN `conformance-suite`, SAN `localhost.emobix.co.uk`) - the
    /// suite image ships a self-signed cert no browser trusts, so the
    /// rig mounts this platform-CA leaf over it (auth DESIGN §9a.2 1b,
    /// front-channel browser tests cannot run against an
    /// untrusted ingress).
    pub conformance_suite_cert: (PathBuf, bool),
    /// `(workload, minted?)` for each operator-requested pre-mint - the
    /// boot-order break for hard-gated services.
    pub minted_workloads: Vec<(String, bool)>,
}

/// The m2m identity dir - the same resolution the SDK's factory uses
/// (`SENTIN8_M2M_CREDENTIALS_DIR`, else `{SENTIN8_SECRETS_DIR}/m2m-
/// credentials`); the mint writes the same filenames the factory reads.
fn m2m_identity_dir() -> PathBuf {
    PathBuf::from(sentin8::config::m2m_credentials_dir())
}

/// The infra plane's CA family - the `pq` family ALWAYS (DESIGN §4.1d):
/// the infra plane is internal, so it never uses the transport mode's
/// family. Every infra mint site resolves through this one function, never
/// an ad-hoc family choice.
fn infra_ca_family(config: &AcmeConfig) -> Result<CaFamily, String> {
    CaFamily::ensure_family(config, crate::ca::Family::Pq)
}

/// Mint a named leaf when missing/exiring; return its cert path + whether
/// a fresh mint happened. `sans` may be empty for client-only leaves
/// (the classical leaf builder falls back to the CN; client-auth
/// verification uses the CN).: the mint goes through the
/// ACTIVE mode's family and the reuse predicate is family-checked - a
/// still-valid leaf of the wrong signature family (a stale leaf minted
/// under another mode) is re-minted, never served.
fn ensure_leaf(
    config: &AcmeConfig,
    dir: &Path,
    base: &str,
    cn: &str,
    sans: &[String],
) -> Result<(PathBuf, bool), String> {
    let cert_path = dir.join(format!("{base}.crt"));
    let key_path = dir.join(format!("{base}.key"));
    // Read the leaf's ISSUER DN (the family marker) and compare it
    // against the CONFIG's intermediate.: the config is the
    // ACTIVE mode's (the offline mint's per-mode derivation), so the
    // comparison is against the active family's intermediate - a leaf
    // issued by any other family (e.g. a stale classical leaf under
    // exclusive) fails and is re-minted.
    let leaf_pem = std::fs::read(&cert_path).unwrap_or_default();
    let int_pem = std::fs::read(config.intermediate_ca_cert_path()).unwrap_or_default();
    if leaf_is_valid(&cert_path)
        && crate::ca::leaf_issuer_dn_matches_intermediate(&leaf_pem, &int_pem)
        && leaf_covers_sans(&cert_path, sans)
    {
        return Ok((cert_path, false));
    }
    let family = infra_ca_family(config)?;
    let (cert_pem, key_pem) = family.sign_leaf(cn, sans, config.leaf_cert_days)?;
    std::fs::write(&cert_path, &cert_pem)
        .map_err(|e| format!("write {}: {e}", cert_path.display()))?;
    std::fs::write(&key_path, &key_pem)
        .map_err(|e| format!("write {}: {e}", key_path.display()))?;
    set_owner_only(&cert_path)?;
    set_owner_only(&key_path)?;
    Ok((cert_path, true))
}

/// Mint a named client-auth leaf when missing/expiring; return its cert
/// path + whether a fresh mint happened. The EKU is `ClientAuth`
/// (`sign_client_leaf` - the same profile every workload m2m pair uses):
/// Valkey's server-side client-cert verification enforces purpose, so a
/// ServerAuth leaf is rejected with `unsupported certificate` (alert 43).
/// PostgreSQL's client-cert verification (`cert` auth) accepts the same
/// ClientAuth profile - one leaf format serves both planes.
fn ensure_client_leaf(
    config: &AcmeConfig,
    dir: &Path,
    base: &str,
    cn: &str,
) -> Result<(PathBuf, bool), String> {
    let cert_path = dir.join(format!("{base}.crt"));
    let key_path = dir.join(format!("{base}.key"));
    // Read the leaf's ISSUER DN (the family marker) and compare it
    // against the CONFIG's intermediate (the infra plane's classical
    // pin - an exclusive-issued client leaf fails and is re-minted).
    let leaf_pem = std::fs::read(&cert_path).unwrap_or_default();
    let int_pem = std::fs::read(config.intermediate_ca_cert_path()).unwrap_or_default();
    if leaf_is_valid(&cert_path)
        && crate::ca::leaf_issuer_dn_matches_intermediate(&leaf_pem, &int_pem)
    {
        return Ok((cert_path, false));
    }
    let family = infra_ca_family(config)?;
    let (cert_pem, key_pem) = family.sign_client_leaf(cn, config.leaf_cert_days)?;
    // The identity dir may not exist on a fresh checkout (state is
    // disposable - a wholesale delete must not break re-materialization).
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    std::fs::write(&cert_path, &cert_pem)
        .map_err(|e| format!("write {}: {e}", cert_path.display()))?;
    std::fs::write(&key_path, &key_pem)
        .map_err(|e| format!("write {}: {e}", key_path.display()))?;
    set_owner_only(&cert_path)?;
    set_owner_only(&key_path)?;
    Ok((cert_path, true))
}

/// The TLS-only host-based-authentication file for the PostgreSQL plane
/// (group DESIGN.md §3.2). Hostssl `cert` rules ONLY - no `host` (plaintext)
/// line exists, and the `cert` method means the certificate decides the
/// connection: no password is ever checked. The container-local
/// unix-socket `trust` line keeps `pg_isready` (the compose healthcheck)
/// and in-container operator shells working - it is not reachable from
/// outside the container.
fn pg_hba_conf_contents() -> &'static str {
    "# PostgreSQL certificate identity (group DESIGN.md §3.2).\n\
     # hostssl + cert ONLY - the plane is TLS-only, the certificate is the\n\
     # credential, and there are no passwords. `pgm` maps the client cert\n\
     # CN to the connecting role (see pg_ident.conf - registration-driven,\n\
     # appended by `sentin8-cli vertical enroll`).\n\
     local   all all                       trust\n\
     hostssl all all 127.0.0.1/32  cert map=pgm clientcert=verify-full\n\
     hostssl all all ::1/128       cert map=pgm clientcert=verify-full\n\
     hostssl all all all           cert map=pgm clientcert=verify-full\n"
}

/// The identity-map seed: the header plus the FIXED operator mapping (the
/// `valkey-admin` analogue - the DDL/ops identity `db bootstrap`, enroll,
/// and dev tooling present). Per-workload rows (`m2m-{workload}` →
/// `{role}`) are appended by `sentin8-cli vertical enroll` and `db
/// bootstrap` - the seed never encodes a service identity, and NO regex
/// row exists: an unmapped CN fails the `cert` rule closed (the Valkey
/// `default`-user-off posture, mirrored).
fn pg_ident_conf_contents() -> &'static str {
    "PostgreSQL certificate identity map (group DESIGN.md §3.2).\n\
     One map (`pgm`): SYSTEM-USERNAME is the client cert's CN, PG-USERNAME\n\
     is the connecting role. Rows are written by `make infra-tls` (the fixed\n\
     operator mapping below) and `sentin8-cli vertical enroll` (every\n\
     service's declared roles - registration-driven, zero core vertical\n\
     knowledge). PostgreSQL re-reads this file per connection - rows apply\n\
     without a server restart. An unmapped CN authenticates as nothing.\n\
     # MAPNAME  SYSTEM-USERNAME      PG-USERNAME\n\
     pgm        m2m-postgres-ops     sentin8\n"
}

/// Write the `pg_hba.conf`/`pg_ident.conf` seeds when missing. Unlike the
/// leaves these are static text - an existing file is left untouched so
/// the enroll-appended ident rows survive re-runs (the operator rows are
/// idempotent text; re-minting a cert never rewrites them).
fn ensure_pg_hba_conf(dir: &Path) -> Result<PathBuf, String> {
    let path = dir.join("pg_hba.conf");
    if !path.exists() {
        std::fs::write(&path, pg_hba_conf_contents())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(path)
}

/// [`ensure_pg_hba_conf`] - but for `pg_ident.conf`. Never overwrites: the
/// enroll pass owns the appended rows after first mint.
fn ensure_pg_ident_conf(dir: &Path) -> Result<PathBuf, String> {
    let path = dir.join("pg_ident.conf");
    if !path.exists() {
        std::fs::write(&path, pg_ident_conf_contents())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(path)
}

/// Whether the leaf on disk is present and outside the renewal window.
/// Reuses the m2m crate's NotAfter walk discipline: a PEM whose validity
/// cannot be parsed counts as invalid (fail toward mint, never toward
/// serving an unverifiable identity).
fn leaf_is_valid(cert_path: &Path) -> bool {
    let Ok(pem) = std::fs::read_to_string(cert_path) else {
        return false;
    };
    match crate::ca::pem_not_after(&pem) {
        Some(not_after) => {
            let now = chrono::Utc::now();
            now < not_after && (not_after - now).num_days() > RENEWAL_WINDOW_DAYS
        }
        None => false,
    }
}

/// Whether the leaf's SAN list covers every requested name (the
/// `--infra-sans` reuse contract): a valid, unexpired leaf that is MISSING
/// a requested SAN must be re-minted, not reused - the appliance dials the
/// infra by compose service name and `verify-full` fails the handshake on
/// an absent SAN. SAN parsing is textual (the Subject Alternative Name
/// extension's DNS/IP lines) - no full X.509 parse needed for coverage.
fn leaf_covers_sans(cert_path: &Path, sans: &[String]) -> bool {
    if sans.is_empty() {
        return true;
    }
    let Ok(pem) = std::fs::read_to_string(cert_path) else {
        return false;
    };
    sans.iter().all(|want| {
        let needle_dns = format!("DNS:{want}");
        let needle_ip = format!("IP Address:{want}");
        let needle_ip2 = format!("IP:{want}");
        pem.contains(&needle_dns) || pem.contains(&needle_ip) || pem.contains(&needle_ip2)
    })
}

/// 0600 - the `.key` files are private keys; the `.crt` files pair with
/// them and gain nothing from wider reads.
fn set_owner_only(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
