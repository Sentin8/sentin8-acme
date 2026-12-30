// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Acme
// SPDX-License-Identifier: Apache-2.0

//! Shared application state.

use std::collections::HashMap;
use std::time::SystemTime;
use tokio::sync::RwLock;

use crate::ca::CaFamily;
use crate::config::AcmeConfig;
use crate::upstream::UpstreamClient;

/// Shared application state for the ACME server.
pub struct AppState {
    /// Shield (Sentin8:Policy) engine: additional gate for the admin UI paths.
    pub policy: std::sync::Arc<crate::policy::Engine>,
    /// Runtime configuration.
    pub config: AcmeConfig,
    /// The `pq` CA family - the post-quantum chain (SLH-DSA root / ML-DSA-65
    /// intermediate + leaves). Serves every INTERNAL identity: service
    /// hostnames, workload mTLS pairs, ACME's own `-tls` pair, the infra
    /// plane. Ensure at boot from `{acme_data_dir}/exclusive`.
    pub ca_pq: CaFamily,
    /// The `edge` CA family - the ECDSA chain an unmanaged browser verifies.
    /// Serves browser-reached names (DESIGN §4.1d). Ensure at boot from
    /// `{acme_data_dir}/classical`.
    pub ca_edge: CaFamily,
    /// The upstream ACME relay (external domains, DESIGN §4.2). `None` when
    /// this deployment may not order externally - either
    /// `SENTIN8_ACME_FORCE_INTERNAL` is set or no upstream directory is
    /// configured. The client is then never constructed: a box that can
    /// only use the platform CA has no outbound ACME path at all.
    pub upstream: Option<UpstreamClient>,
    /// Issuer base URL used to build authz/finalize/cert URLs.
    pub issuer: String,
    /// In-memory nonce store (replay protection, RFC 8555 §6.5).
    pub nonces: RwLock<HashMap<String, SystemTime>>,
    /// DB connection pool for the outbox table.
    pub pool: sqlx::PgPool,
    /// Shared Shield policy-admin surface.
    pub admin: sentin8::shield::admin::SharedAdminState,
    /// Which hostnames may be served by a public CA (DESIGN §4.1b):
    /// the enroll/app-creation-published `tls:exposure` map, boot-loaded
    /// into memory. Absent ⇒ internal (platform CA). The order path reads
    /// this snapshot - no DB, no network.
    pub exposure: sentin8::auth::workload_registry::ExposureMap,
    /// The fleet-ownership oracle (DESIGN §4.1): the Sys owner
    /// API `GET /v1/resolve/hostname` presented with this service's
    /// `{service}-tls` certificate identity (database-free). A local order
    /// is signed only for a name this answers for (or a built-in local
    /// form / a name inside the configured `SENTIN8_DOMAIN` namespace).
    pub hosts: sentin8::tls::context::HostContextResolver,
    /// The workload registry map (`m2m:workloads`), boot-loaded. The
    /// issuance gate refuses a workload whose record is `enabled=false`
    /// (design §3.1 rule 8).
    pub workloads: sentin8::auth::workload_registry::WorkloadMap,
}

impl AppState {
    /// Build state with a fresh (empty) policy engine - tests only.
    pub fn new(config: AcmeConfig, ca_pq: CaFamily, ca_edge: CaFamily, pool: sqlx::PgPool) -> Self {
        Self::with_policy_engine(config, ca_pq, ca_edge, pool, None)
    }

    /// Build state over an EXISTING engine: the boot path loads ONE engine
    /// and the request path must evaluate THAT instance - a second engine
    /// would hold an empty cache and deny fail-closed (fail-closed is
    /// non-negotiable). `engine` is `None` only for tests (`new`).
    pub fn with_policy_engine(
        config: AcmeConfig,
        ca_pq: CaFamily,
        ca_edge: CaFamily,
        pool: sqlx::PgPool,
        engine: Option<std::sync::Arc<crate::policy::Engine>>,
    ) -> Self {
        Self::with_state(
            config,
            ca_pq,
            ca_edge,
            pool,
            engine,
            sentin8::auth::workload_registry::ExposureMap::boot_load_empty("sentin8:acme"),
        )
    }

    /// Build state over an ALREADY-LOADED exposure map (DESIGN §4.1b).
    ///
    /// The boot path loads the `tls:exposure` hash EAGERLY and hands it in:
    /// the previous `boot_load_empty` bootstrap made the first order after
    /// every restart classify every hostname as `internal` (empty map ⇒
    /// platform CA) until the 30 s refresh landed - observed live as a
    /// platform-CA leaf minted for a hostname the fleet had already declared
    /// `external`. An unreachable Valkey still fails open (empty map) inside
    /// the caller, so boot never blocks on it.
    pub fn with_state(
        config: AcmeConfig,
        ca_pq: CaFamily,
        ca_edge: CaFamily,
        pool: sqlx::PgPool,
        engine: Option<std::sync::Arc<crate::policy::Engine>>,
        exposure: sentin8::auth::workload_registry::ExposureMap,
    ) -> Self {
        // The issuer base URL is used to build authz, finalize, and cert
        // URLs in account/order responses. It is the DERIVED platform
        // service base (DESIGN §2,) - port-free: in-fleet
        // consumers (the sentin8-tls on-demand resolver) pin the
        // discovered instance address with reqwest's `.resolve()`, where
        // a port inside the URL would override the pin and strand the
        // fetch on a respawned instance's old port. The directory
        // handler derives its URLs from the request's Host header
        // (auto-scale friendly); this base serves the handlers that do
        // not see the request.
        let issuer = format!(
            "https://{}",
            sentin8::config::Sentin8Config::from_env().platform_domain("sentin8:acme")
        );
        let policy = engine
            .unwrap_or_else(|| std::sync::Arc::new(crate::policy::Engine::new("sentin8:acme")));
        // Lazy by design (DESIGN §4.1b): a deployment that may not order
        // externally never builds the upstream client - force-internal and
        // upstream-less boxes have no outbound ACME path at all.
        let upstream = if config.may_order_external() {
            Some(
                UpstreamClient::new(&config)
                    .map_err(|e| format!("upstream client init: {e}"))
                    .expect("upstream client init"),
            )
        } else {
            tracing::info!(
                force_internal = config.force_internal,
                "acme: no upstream relay - every order is signed by the platform CA"
            );
            None
        };
        Self {
            admin: sentin8::shield::admin::SharedAdminState {
                service: "sentin8:acme".to_string(),
                pool: pool.clone(),
                policy: policy.clone(),
                auth_client: std::sync::Arc::new(config.auth_client.clone()),
            },
            config,
            ca_pq,
            ca_edge,
            upstream,
            issuer,
            nonces: RwLock::new(HashMap::new()),
            pool,
            policy,
            // The caller hands in the EAGERLY boot-loaded map
            // (`with_state`); tests use `with_policy_engine`'s empty map,
            // which classifies everything internal (the fail-safe default).
            exposure,
            // The ownership oracle reuses the database-free
            // host-context resolver (Sys owner API, `sentin8-acme-tls`
            // cert identity). Own cache, tenant-plane TTL.
            hosts: sentin8::tls::context::HostContextResolver::new(
                sentin8::tls::MappingCache::new(),
                "sentin8:acme",
            ),
            // The workload registry map: an empty snapshot in tests
            // (`boot_load_empty`); the boot path loads the live map.
            workloads: sentin8::auth::workload_registry::WorkloadMap::boot_load_empty(
                "sentin8:acme",
            ),
        }
    }
}

impl AppState {
    /// The CA family a mint is dispatched to (DESIGN §4.1d): `Pq` for every
    /// internal identity, `Edge` for a browser-reached name.
    pub fn family_ca(&self, family: crate::ca::Family) -> &CaFamily {
        match family {
            crate::ca::Family::Pq => &self.ca_pq,
            crate::ca::Family::Edge => &self.ca_edge,
        }
    }
}
