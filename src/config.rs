// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Acme
// SPDX-License-Identifier: Apache-2.0

//! Acme configuration loaded from environment variables.

#![deny(missing_docs)]

use std::env;
use std::path::PathBuf;

/// Parse a `u64` from the environment, falling back to `default` when the
/// variable is absent, empty, or not a number.
///
/// The budget knobs are deliberately tolerant: a typo must
/// not brick cert issuance, and the default is always the SAFE (tighter)
/// value, so a malformed override never widens the valve.
fn env_u64(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

/// Characters a record identifier may contain: ASCII letters, digits,
/// underscore, hyphen, up to 64 characters.
pub fn is_safe_record_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Build a record path under `dir` for `name`, refusing names that are not
/// safe record identifiers and paths that do not stay inside `dir`
/// (DESIGN.md §4, invariant 11).
pub fn safe_record_path(dir: &std::path::Path, name: &str) -> Result<(String, PathBuf), String> {
    let base = name.strip_suffix(".json").unwrap_or(name);
    if !is_safe_record_id(base) {
        return Err(format!("invalid record identifier {name:?}"));
    }
    let path = dir.join(name);
    // Defense in depth: the component check above already rejects `..`,
    // separators and absolute paths; this asserts the join stayed inside.
    if path.parent() != Some(dir) {
        return Err(format!("record identifier {name:?} escapes its directory"));
    }
    Ok((base.to_string(), path))
}

/// Acme runtime configuration, sourced from environment variables set by
/// captain (`SENTIN8_ACME_*`).
#[derive(Debug, Clone)]
pub struct AcmeConfig {
    /// HTTPS listen port.
    pub port: u16,
    /// Data directory (CA material, accounts, orders, certificates).
    pub data_dir: PathBuf,
    /// Root CA validity in days.
    pub root_ca_days: u64,
    /// Intermediate CA validity in days.
    pub intermediate_ca_days: u64,
    /// Leaf certificate validity in days.
    pub leaf_cert_days: u64,
    /// Whether to install the Root CA into OS + NSS trust stores at boot.
    pub install_trust_store: bool,
    /// The platform root domain used to derive the acme hostname.
    pub sentin8_domain: String,
    /// Public ACME provider directory URL for external domains (Let's Encrypt / ZeroSSL).
    /// Empty string = local-only mode (no proxy).
    pub upstream_directory_url: String,
    /// Contact email for the upstream ACME account.
    pub upstream_contact: String,
    /// Optional PEM file pinning the upstream CA chain (external domains).
    /// Empty = verify the upstream against the system roots.
    pub upstream_ca_pem: String,
    /// Force the platform CA as the ONLY issuer (DESIGN §4.1b).
    ///
    /// When true, every `external` entry in the exposure map is ignored:
    /// all orders short-circuit to the Intermediate CA and the upstream
    /// client is never consulted. The deliberate escape hatch for
    /// air-gapped rigs, offline appliances, and deployments with no
    /// outbound path to a public ACME directory. From
    /// `SENTIN8_ACME_FORCE_INTERNAL`.
    pub force_internal: bool,
    /// The outbound issuance budget (DESIGN §4.2c) - the
    /// valve that keeps a retry storm from draining a public CA's
    /// per-registered-domain allowance.
    pub budget: crate::budget::Budget,
    /// DNS provider for DNS-01 wildcard challenges (DESIGN
    /// §4.2b). Empty = no provider - a wildcard order is rejected
    /// fail-closed at new-order. From `SENTIN8_ACME_DNS_PROVIDER`
    /// (currently `cloudflare`).
    pub dns_provider: String,
    /// DNS provider API token - the operator-scoped
    /// credential for TXT record publish/clear. Empty = no provider.
    /// From `SENTIN8_ACME_DNS_API_TOKEN`. Stored by reference in env
    /// conventions; acme reads the literal value from its own
    /// operator-controlled environment (the same posture as
    /// `SENTIN8_ACME_UPSTREAM_CONTACT`).
    pub dns_api_token: String,
    /// DNS zone the provider token is scoped to - e.g.
    /// `ibank.example.com`. The `_acme-challenge` TXT record publishes
    /// under `{zone}` (or its subzone, derived from the identifier).
    /// From `SENTIN8_ACME_DNS_ZONE`.
    pub dns_zone: String,
    /// DNS provider API base URL. Defaults to the
    /// provider's public endpoint (`cloudflare` →
    /// `https://api.cloudflare.com/client/v4`); the override exists for
    /// test rigs and API mirrors. From `SENTIN8_ACME_DNS_API_BASE`.
    pub dns_api_base: String,
    /// Database URL for the outbox table.
    pub database_url: String,
    /// Bus base URL for event publication.
    pub sentin8_bus_url: String,
    /// Bus stream family for Acme events (default `"acme"`).
    pub stream_family: String,
    /// Valkey URL for publishing traffic metrics to `stat:metrics:tls`
    /// (same channel proxy uses). Empty = metrics flush disabled.
    pub valkey_url: String,
    /// Auth client config for admin token verification.
    pub sentin8_auth_url: String,
    /// Auth client for token verification.
    pub auth_client: sentin8::auth::client::Client,
}

impl AcmeConfig {
    /// Load configuration from environment variables.
    pub fn from_env() -> Self {        let sentin8_domain = env::var("SENTIN8_DOMAIN").unwrap_or_else(|_| "local.sentin8.dev".into());
        // FHS: /var/lib/sentin8/tls (prod), or SENTIN8_ACME_DATA_DIR override, or
        // $HOME/.sentin8/acme (dev fallback for backward compat).
        //
        // the data dir is PER-PQ-MODE (`{base}/{pq_mode}`) - the
        // CA hierarchy, accounts, orders, and certificates live under
        // the mode's own directory (acme DESIGN "Filesystem layout"). A
        // mode flip populates the other directory from scratch; a leaf
        // minted for another posture is unreachable by construction. Host
        // and appliance share the base mount and the same operator .env,
        // so both planes resolve the SAME mode dir.
        let data_dir = {
            let base = env::var("SENTIN8_ACME_DATA_DIR")
                .unwrap_or_else(|_| sentin8::config::tls_dir());
            sentin8::config::acme_data_dir_mode(&base)
        };
        Self {
            port: env::var("SENTIN8_ACME_PORT")
                .expect("SENTIN8_ACME_PORT must be set by captain")
                .parse()
                .expect("SENTIN8_ACME_PORT must be a valid u16"),
            data_dir: PathBuf::from(data_dir),
            root_ca_days: env::var("SENTIN8_ACME_ROOT_CA_DAYS")
                .unwrap_or("3650".into())
                .parse()
                .unwrap_or(3650),
            intermediate_ca_days: env::var("SENTIN8_ACME_INTERMEDIATE_CA_DAYS")
                .unwrap_or("1825".into())
                .parse()
                .unwrap_or(1825),
            leaf_cert_days: env::var("SENTIN8_ACME_LEAF_CERT_DAYS")
                .unwrap_or("90".into())
                .parse()
                .unwrap_or(90),
            install_trust_store: env::var("SENTIN8_ACME_INSTALL_TRUST_STORE")
                .map(|v| v != "false")
                .unwrap_or(true),
            sentin8_domain,
            upstream_directory_url: env::var("SENTIN8_ACME_UPSTREAM_DIRECTORY_URL")
                .unwrap_or_default(),
            upstream_contact: env::var("SENTIN8_ACME_UPSTREAM_CONTACT")
                .unwrap_or_else(|_| "a@m.n".into()),
            upstream_ca_pem: env::var("SENTIN8_ACME_UPSTREAM_CA_PEM").unwrap_or_default(),
            force_internal: env::var("SENTIN8_ACME_FORCE_INTERNAL")
                .map(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
                .unwrap_or(false),
            budget: crate::budget::Budget {
                per_host_per_day: env_u64("SENTIN8_ACME_BUDGET_PER_HOST_PER_DAY", 3),
                per_hour: env_u64("SENTIN8_ACME_BUDGET_PER_HOUR", 30),
                per_week: env_u64("SENTIN8_ACME_BUDGET_PER_WEEK", 40),
            },
            dns_provider: env::var("SENTIN8_ACME_DNS_PROVIDER")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase(),
            dns_api_token: env::var("SENTIN8_ACME_DNS_API_TOKEN").unwrap_or_default(),
            dns_zone: env::var("SENTIN8_ACME_DNS_ZONE")
                .unwrap_or_default()
                .trim()
                .trim_matches('.')
                .to_ascii_lowercase(),
            dns_api_base: env::var("SENTIN8_ACME_DNS_API_BASE")
                .unwrap_or_default()
                .trim()
                .trim_end_matches('/')
                .to_string(),
            // (DESIGN §3): explicit override → else the
            // DERIVED identity DSN. The legacy operator `DATABASE_URL` is
            // NEVER a fallback: under the superuser role the unqualified
            // outbox INSERT resolves through the operator search_path
            // (`auth, sys, …`) and lands in another service's
            // `auth.outbox` (DESIGN §8 invariant 7 - no silent shared-role
            // fallback).
            database_url: env::var("SENTIN8_ACME_DATABASE_URL")
                .unwrap_or_else(|_| sentin8::config::service_database_url("sentin8:acme")),
            sentin8_bus_url: env::var("SENTIN8_BUS_URL")
                .unwrap_or_else(|_| sentin8::config::Sentin8Config::from_env().sentin8_bus_url()),
            stream_family: env::var("SENTIN8_ACME_STREAM_FAMILY").unwrap_or_else(|_| "acme".into()),
            valkey_url: env::var("SENTIN8_ACME_VALKEY_URL").unwrap_or_else(|_| {
                // override chain → else the plane-derived URL.
                std::env::var("VALKEY_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(sentin8::config::service_valkey_url)
            }),
            sentin8_auth_url: env::var("SENTIN8_AUTH_URL").unwrap_or_else(|_| {
                sentin8::config::Sentin8Config::from_env()
                    .sentin8_auth_url()
                    .to_string()
            }),
            auth_client: sentin8::auth::client::Client::new(sentin8::auth::client::ClientOptions {
                base_url: env::var("SENTIN8_AUTH_ISSUER").unwrap_or_else(|_| {
                    sentin8::config::Sentin8Config::from_env().sentin8_auth_issuer()
                }),
                ..Default::default()
            }),
        }
    }

    /// The base data directory, with any trailing mode segment stripped.
    ///
    /// The active-mode config's `data_dir` is `{base}/{pq_mode}`; the two
    /// certificate families own sibling stores under the same base
    /// (`{base}/exclusive` for the PQ chain, `{base}/classical` for the edge
    /// chain - DESIGN §4.1d). A config built by hand (tests) whose directory
    /// does not end in a mode word is its own base.
    pub fn base_data_dir(&self) -> PathBuf {
        match self.data_dir.file_name().and_then(|s| s.to_str()) {
            Some("classical") | Some("hybrid") | Some("exclusive") => self
                .data_dir
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.data_dir.clone()),
            _ => self.data_dir.clone(),
        }
    }

    /// A copy of this config scoped to a NAMED CA store directory
    /// (`{base}/{mode}`) - the per-family store the family dispatch ensures
    /// under. Rejects an unknown mode word: a typo must fail loudly, never
    /// silently mint into a wrongly named directory.
    pub fn for_store_mode(&self, mode: &str) -> Result<Self, String> {
        match mode {
            "classical" | "hybrid" | "exclusive" => {}
            other => {
                return Err(format!(
                    "unknown PQ mode '{other}' (expected classical, hybrid, or exclusive)"
                ))
            }
        }
        let mut scoped = self.clone();
        scoped.data_dir = self.base_data_dir().join(mode);
        Ok(scoped)
    }

    /// Directory holding the CA hierarchy material.
    pub fn ca_dir(&self) -> PathBuf {
        self.data_dir.join("ca")
    }

    /// Path of the Root CA certificate.
    pub fn root_ca_cert_path(&self) -> PathBuf {
        self.ca_dir().join("root-ca.crt")
    }

    /// Path of the Root CA private key (0600).
    pub fn root_ca_key_path(&self) -> PathBuf {
        self.ca_dir().join("root-ca.key")
    }

    /// Path of the Intermediate CA certificate.
    pub fn intermediate_ca_cert_path(&self) -> PathBuf {
        self.ca_dir().join("intermediate-ca.crt")
    }

    /// Path of the Intermediate CA private key (0600).
    /// Per-PQ-mode (same as the cert - see `intermediate_ca_cert_path`).
    pub fn intermediate_ca_key_path(&self) -> PathBuf {
        self.intermediate_ca_cert_path()
            .with_file_name("intermediate-ca.key")
    }

    /// Directory of ACME account records.
    pub fn accounts_dir(&self) -> PathBuf {
        self.data_dir.join("accounts")
    }

    /// Directory of order and authorization records.
    pub fn orders_dir(&self) -> PathBuf {
        self.data_dir.join("orders")
    }

    /// Directory of issued certificates.
    pub fn certs_dir(&self) -> PathBuf {
        self.data_dir.join("certificates")
    }

    /// Directory of one certificate (cert, key, metadata).
    pub fn cert_dir(&self, cert_id: &str) -> PathBuf {
        self.certs_dir().join(cert_id)
    }

    /// Directory of one certificate, refusing an identifier that is not a
    /// safe record name (DESIGN.md §4, invariant 11).
    pub fn safe_cert_dir(&self, cert_id: &str) -> Result<PathBuf, String> {
        let (name, path) = safe_record_path(&self.certs_dir(), cert_id)?;
        if name != cert_id {
            return Err(format!("invalid certificate id {cert_id:?}"));
        }
        Ok(path)
    }

    /// Certificate PEM path for a cert id.
    pub fn cert_path(&self, cert_id: &str) -> PathBuf {
        self.cert_dir(cert_id).join("cert.pem")
    }

    /// Private key PEM path for a cert id.
    pub fn cert_key_path(&self, cert_id: &str) -> PathBuf {
        self.cert_dir(cert_id).join("key.pem")
    }

    /// Issuance metadata path for a cert id.
    pub fn cert_meta_path(&self, cert_id: &str) -> PathBuf {
        self.cert_dir(cert_id).join("metadata.json")
    }

    /// Order record path for an order id, refusing a non-record identifier.
    pub fn safe_order_path(&self, order_id: &str) -> Result<PathBuf, String> {
        safe_record_path(&self.orders_dir(), &format!("{order_id}.json"))
            .map(|(_, p)| p)
    }

    /// Authorization record path for an authz id, refusing a non-record
    /// identifier.
    pub fn safe_authz_path(&self, authz_id: &str) -> Result<PathBuf, String> {
        safe_record_path(&self.orders_dir(), &format!("authz-{authz_id}.json"))
            .map(|(_, p)| p)
    }

    /// Path to the upstream ACME account file (for external domain proxying).
    ///
    /// one file per issuer environment -
    /// `{data_dir}/upstream/{env}/account.json`. An ACME kid is bound to
    /// the directory that issued it (RFC 8555 §7.3), so a single shared
    /// file made a staging/production switch a permanent
    /// `accountDoesNotExist` on every order (the 2026-11-20 migration had
    /// to park the file by hand). Namespacing by [`Self::issuer_env`]
    /// retires that failure class: the account for the configured
    /// directory is the only one this process can read.
    pub fn upstream_account_path(&self) -> PathBuf {
        PathBuf::from(sentin8::config::upstream_account_dir_for(
            &self.data_dir.to_string_lossy(),
            &self.issuer_env(),
        ))
        .join("account.json")
    }

    /// The issuer environment this configuration targets - `local`,
    /// `staging`, `production`, or `custom-{host}`. The single
    /// word the account path, the certificate provenance stamp, and the
    /// `sentin8-tls` leaf cache are all namespaced by, so a directory
    /// switch moves every issuer-scoped store together.
    pub fn issuer_env(&self) -> String {
        sentin8::config::upstream_env_for(&self.upstream_directory_url, self.force_internal)
    }

    /// Whether ACME proxy mode is enabled (non-empty upstream URL).
    pub fn proxy_mode_enabled(&self) -> bool {
        !self.upstream_directory_url.is_empty()
    }

    /// Whether an identifier may be served by a public CA (DESIGN §4.1).
    ///
    /// `SENTIN8_ACME_FORCE_INTERNAL=true` wins over everything: the
    /// platform CA is the only issuer, so no order can leave the box even
    /// if the exposure map carries a stale `external` entry. Otherwise an
    /// external hostname requires an upstream directory to relay to - a
    /// missing upstream is a rejection, never a silent downgrade to the
    /// platform CA (the name is publicly resolvable and the platform root
    /// is not in the public trust store).
    pub fn may_order_external(&self) -> bool {
        !self.force_internal && !self.upstream_directory_url.is_empty()
    }

    /// Whether DNS-01 is required for the identifier shape (
    /// DESIGN §4.2b): a wildcard identifier cannot be validated by
    /// HTTP-01 (RFC 8555 §8.4 - the challenge validates the covered
    /// name's HTTP endpoint, which does not exist for `*`), so the
    /// shape routes to DNS-01. The selection is by identifier shape,
    /// never an operator knob.
    pub fn requires_dns01(&self, identifier: &str) -> bool {
        identifier.starts_with("*.")
    }

    /// Whether a DNS provider profile is configured for DNS-01 (an
    /// empty provider, token, OR zone disables the path - each is
    /// necessary; a partial profile is fail-closed as if absent).
    pub fn dns01_configured(&self) -> bool {
        !self.dns_provider.is_empty()
            && !self.dns_api_token.is_empty()
            && !self.dns_zone.is_empty()
    }

    /// Create the data directory layout (ca, accounts, orders, certificates).
    pub fn init_dirs(&self) -> Result<(), String> {
        for sub in ["ca", "accounts", "orders", "certificates"] {
            std::fs::create_dir_all(self.data_dir.join(sub)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}
