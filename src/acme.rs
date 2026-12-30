// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Acme
// SPDX-License-Identifier: Apache-2.0

//! ACME protocol implementation (RFC 8555).
//!
//! Directory, nonce, account registration, order creation, authorization
//! + challenge, HTTP-01 verification, local-domain short-circuit, order
//! finalize + certificate issuance, and revocation.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::state::AppState;

// ── Directory (RFC 8555 §7.1.1) ────────────────────────────────────────

/// `GET /acme/directory` - ACME directory object (RFC 8555 §7.1.1).
///
/// URLs are derived from the incoming request's scheme and Host header so
/// they remain correct on any port or replica (auto-scale friendly).
#[utoipa::path(
    get,
    path = "/acme/directory",
    responses(
        (status = 200, description = "RFC 8555 directory (resource URLs resolved from the request Host)", body = AcmeDirectory),
    ),
    security(),
)]
pub async fn directory_handler(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
) -> impl IntoResponse {
    // Build the base URL from the incoming request's host and the transport it
    // actually arrived on.
    //
    // `request.uri().scheme_str()` is ALWAYS None server-side: RFC 7230
    // origin-form request targets carry a path only, so the scheme is not in
    // the request line. Reading it made every ACME directory advertise
    // `http://` URLs while the listener serves TLS only, so an RFC 8555 client
    // that takes the directory at its word (which is what the spec requires)
    // sent its next request to a plaintext port and hung until its own
    // timeout. RFC 8555 §7.1 requires these URLs to be the ones the server
    // actually answers on.
    let host = request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or(&state.issuer);
    let base = format!("https://{host}/acme");
    Json(AcmeDirectory {
        new_nonce: format!("{base}/new-nonce"),
        new_order: format!("{base}/new-order"),
        key_change: format!("{base}/key-change"),
    })
}

// ── Nonce (RFC 8555 §6.5) ──────────────────────────────────────────────

/// `GET/HEAD /acme/new-nonce` - issue a fresh anti-replay nonce
/// (RFC 8555 §6.5), returned in the `Replay-Nonce` header.
pub async fn new_nonce(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let nonce = generate_nonce();
    state
        .nonces
        .write()
        .await
        .insert(nonce.clone(), SystemTime::now());
    (
        StatusCode::OK,
        [("Replay-Nonce", nonce)],
        axum::body::Body::empty(),
    )
}

// ── Order (RFC 8555 §7.1.3) ────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
#[allow(non_snake_case)]
/// Request body for `POST /acme/new-order`.
pub struct NewOrderRequest {
    /// Certificate identifiers requested (DNS names).
    pub identifiers: Vec<Identifier>,
    /// Earliest requested validity start.
    #[serde(default)]
    pub notBefore: Option<String>,
    /// Latest requested validity end.
    #[serde(default)]
    pub notAfter: Option<String>,
    /// The account making the order (RFC 8555 §6.2 account binding).
    #[serde(default)]
    pub accountId: Option<String>,
    /// The RFC 7638 thumbprint of the signing key - must match the
    /// account's stored thumbprint (RFC 8555 §6.2).
    #[serde(default)]
    pub keyThumbprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
/// An ACME order identifier (DNS name).
pub struct Identifier {
    /// Identifier type (`dns`).
    #[serde(rename = "type")]
    pub id_type: String,
    /// Identifier value (the domain name).
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
/// An ACME order as persisted and returned.
pub struct OrderRecord {
    /// Order id.
    pub id: String,
    /// Lifecycle status (`pending`/`valid`).
    pub status: String,
    /// Requested identifiers.
    pub identifiers: Vec<Identifier>,
    /// Authorization URLs that must be satisfied.
    pub authorizations: Vec<String>,
    /// Finalize URL for submitting the CSR.
    pub finalize: String,
    /// Certificate URL once issued.
    pub certificate: Option<String>,
    /// Creation time (unix seconds).
    pub created_at: u64,
    /// The workload that placed the order (design §3.1 rule 3). Every read,
    /// challenge notify, finalize and download compares it to the caller.
    #[serde(default)]
    pub workload: String,
    /// The certificate family the order is issued under (`pq`/`edge`,
    /// DESIGN §4.1d). Absent on a legacy record - re-derived at finalize.
    #[serde(default)]
    pub family: String,
}

/// `POST /acme/new-order` - create an order (RFC 8555 §7.1.3).
///
/// Mixed local/external identifiers are rejected; external orders are
/// proxied to the upstream ACME provider when proxy mode is enabled,
/// otherwise the local CA issues them after challenge validation.
#[utoipa::path(
    post,
    path = "/acme/new-order",
    responses(
        (status = 201, description = "Order created (authorizations + finalize URLs; locally-signed or relayed upstream)", body = OrderRecord),
        (status = 400, description = "Unsupported/forbidden identifier"),
        (status = 403, description = "Local-domain without proxy mode, or relay proxy off"),
    ),
    security(),
)]
pub async fn new_order(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<NewOrderRequest>,
) -> Response {
    // ── Issuance identity (design §3.1 rule 1) ──
    // The caller's identity is its workload client certificate: the TLS
    // layer verified it against the platform CA and injected
    // `X-Sentin8-Client-Cert-Subject` = `CN=m2m-{workload}`. No certificate
    // is a 401.
    let Some(workload) = crate::issuance::caller_workload(&headers) else {
        return unauthorized("a verified workload certificate is required");
    };
    // Disabled workloads are refused (design §3.1 rule 8). A missing record
    // here is NOT a refusal yet: the entitlement gate below names the only
    // identities that may hold a leaf, and the registry map may not have
    // loaded on a cold start.
    if let Some(rec) = state.workloads.get(&workload).await {
        if !rec.enabled {
            return forbidden("this workload is disabled");
        }
    }

    // The exposure map decides: a hostname declared `external` relays to
    // the upstream CA, everything else is signed by the platform CA.
    // `SENTIN8_ACME_FORCE_INTERNAL` overrides the whole map, so an
    // air-gapped box can never emit a public order no matter what is
    // published. The collapse is `Exposure::effective`, shared with the
    // Sys owner answer and the TLS leaf gate, so the signer and the server
    // cannot disagree. The decision is a per-order value stored on the
    // record; finalize re-derives it (defense in depth).
    let mut kinds = Vec::with_capacity(req.identifiers.len());
    for ident in &req.identifiers {
        let exposure = if is_builtin_local(&ident.value) {
            sentin8::auth::workload_registry::Exposure::Internal
        } else {
            state
                .exposure
                .classify(&ident.value)
                .await
                .effective(state.config.force_internal)
        };
        kinds.push(exposure);
    }
    let all_local = kinds
        .iter()
        .all(|k| *k == sentin8::auth::workload_registry::Exposure::Internal);
    let all_external = kinds
        .iter()
        .all(|k| *k == sentin8::auth::workload_registry::Exposure::External);
    if !all_local && !all_external {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "type": "urn:ietf:params:acme:error:malformed",
                "detail": "mixed internal and external identifiers in a single order are not supported"
            })),
        )
            .into_response();
    }

    // ── External domain relay ──
    // An external order needs an upstream CA. Without one it is REJECTED,
    // never silently downgraded to the platform CA (the name is publicly
    // resolvable and the platform root is not publicly trusted).
    if all_external {
        if state.config.may_order_external() {
            return relay_new_order(&state, &req, &workload).await;
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                "detail": "external hostname requires an upstream ACME provider (SENTIN8_ACME_UPSTREAM_DIRECTORY_URL) and SENTIN8_ACME_FORCE_INTERNAL unset",
            })),
        )
            .into_response();
    }

    // ── Fleet-ownership gate (DESIGN §4.1) ──
    // A LOCAL order is signed by the platform CA only for a name the
    // fleet OWNS: a built-in local form, a hostname inside the configured
    // `SENTIN8_DOMAIN` namespace, or a tenant/app hostname the Sys owner
    // API resolves. An arbitrary external SNI that reached the resolver
    // must never receive a platform-CA leaf for a domain the fleet does
    // not control. External orders relay to the upstream CA, which
    // validates control itself - the gate is local-only.
    for ident in &req.identifiers {
        if !is_fleet_owned(&state, &ident.value).await {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                    "detail": format!(
                        "hostname {} is not owned by this fleet - local orders are limited to fleet hostnames",
                        ident.value
                    ),
                })),
            )
                .into_response();
        }
    }

    // ── Entitlement gate (design §3.1 rule 2) ──
    // The caller may order only a hostname it is entitled to: its own
    // service's hostnames, a built-in local form, or (for the ingress
    // bridge) any fleet-owned hostname.
    for ident in &req.identifiers {
        let resolved = state.hosts.resolve(&ident.value).await;
        if !crate::issuance::entitled(&state, &workload, &ident.value, resolved.as_ref()).await {
            return forbidden("this workload is not entitled to the requested hostname");
        }
    }

    let order_id = Uuid::new_v4().to_string();
    let authz_id = Uuid::new_v4().to_string();
    let base = format!("{}/acme", state.issuer);
    // The certificate family is a property of the plane (DESIGN §4.1d): a
    // browser-reached name gets the `edge` chain, every internal identity the
    // `pq` chain. Stamped on the order so finalize re-derives the same answer.
    let family = match req.identifiers.first() {
        Some(first) => family_for(&state, &first.value).await,
        None => crate::ca::Family::Pq,
    };

    let order = OrderRecord {
        id: order_id.clone(),
        status: "pending".into(),
        identifiers: req.identifiers.clone(),
        authorizations: vec![format!("{base}/authz/{authz_id}")],
        finalize: format!("{base}/order/{order_id}/finalize"),
        certificate: None,
        created_at: now_ts(),
        workload: workload.clone(),
        family: family.as_str().to_string(),
    };

    // Store order
    let order_path = state.config.orders_dir().join(format!("{order_id}.json"));
    std::fs::write(&order_path, serde_json::to_string(&order).unwrap()).ok();

    // Create authorization with challenge
    let authz = AuthorizationRecord {
        id: authz_id.clone(),
        identifier: req.identifiers.into_iter().next().unwrap_or(Identifier {
            id_type: "dns".into(),
            value: "".into(),
        }),
        status: "pending".into(),
        challenges: vec![ChallengeRecord {
            id: Uuid::new_v4().to_string(),
            challenge_type: "http-01".into(),
            status: "pending".into(),
            token: generate_nonce(),
            url: format!("{base}/challenge/{}", Uuid::new_v4()),
        }],
        order_id: Some(order_id.clone()),
        workload: workload.clone(),
    };
    let authz_path = state
        .config
        .orders_dir()
        .join(format!("authz-{authz_id}.json"));
    if let Err(e) = std::fs::write(&authz_path, serde_json::to_string(&authz).unwrap()) {
        tracing::error!("Failed to write authz file: {e} (path={authz_path:?})");
    }

    emit_event(
        &state,
        "sentin8:acme:order:created",
        serde_json::to_value(&order).unwrap_or_default(),
    )
    .await;
    let location = format!("{base}/order/{order_id}");
    (
        StatusCode::CREATED,
        [
            ("Location", location),
            ("Content-Type", "application/json".to_string()),
        ],
        Json(order),
    )
        .into_response()
}

// ── Authorization (RFC 8555 §7.1.4) ─────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
/// An order authorization as persisted and returned.
pub struct AuthorizationRecord {
    /// Authorization id.
    pub id: String,
    /// The identifier being proven.
    pub identifier: Identifier,
    /// Lifecycle status (`pending`/`valid`/`invalid`).
    pub status: String,
    /// Challenges that can prove control of the identifier.
    pub challenges: Vec<ChallengeRecord>,
    /// The order this authorization belongs to. The EXTERNAL (relay)
    /// branch of challenge_ready reads the linked order's RelayState for
    /// the upstream notify target - the mirror authz never carries an
    /// upstream URL (the tls fetcher would otherwise speak to the
    /// upstream directly, unsigned; live finding).
    #[serde(default)]
    pub order_id: Option<String>,
    /// The workload the linked order was placed by (design §3.1 rule 3).
    #[serde(default)]
    pub workload: String,
}

#[derive(Debug, Serialize, Deserialize)]
/// A single authorization challenge.
pub struct ChallengeRecord {
    /// Challenge id.
    pub id: String,
    /// Challenge type (`http-01`).
    pub challenge_type: String,
    /// Lifecycle status (`pending`/`valid`/`invalid`).
    pub status: String,
    /// Challenge token the client echoes at the well-known path.
    pub token: String,
    /// Challenge URL.
    pub url: String,
}

/// `GET /acme/authz/{id}` - fetch an authorization (RFC 8555 §7.1.4).
#[utoipa::path(
    get,
    path = "/acme/authz/{id}",
    params(("id" = String, Path, description = "Authorization id")),
    responses(
        (status = 200, description = "Authorization challenges (RFC 8555 §7.1.4)"),
        (status = 404, description = "Unknown authorization"),
    ),
    security(),
)]
pub async fn get_authz(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    AxumPath(authz_id): AxumPath<String>,
) -> Response {
    // identity + binding (design §3.1 rules 1, 3).
    let caller = match issuance_caller(&state, &headers).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    // the path id is untrusted; a non-record identifier is a 404.
    let path = match state.config.safe_authz_path(&authz_id) {
        Ok(p) => p,
        Err(_) => return (StatusCode::NOT_FOUND, "authorization not found").into_response(),
    };
    match std::fs::read_to_string(&path) {
        Ok(json) => {
            let authz: AuthorizationRecord = match serde_json::from_str(&json) {
                Ok(a) => a,
                Err(_) => {
                    return (StatusCode::NOT_FOUND, "authorization not found").into_response()
                }
            };
            if let Err(resp) = require_same_workload(&authz.workload, &caller) {
                return resp;
            }
            Json(authz).into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, "authorization not found").into_response(),
    }
}

// ── Challenge (RFC 8555 §7.1.4, §8.3) ───────────────────────────────────

/// `POST /acme/challenge/{id}` - signal the challenge is ready for
/// validation (RFC 8555 §8.3). Local orders short-circuit to `valid`
/// (the challenge target is the platform's own host network); external
/// orders notify the upstream CA that its http-01 challenge is ready -
/// the upstream then fetches the key authorization from the proxy's
/// :80 listener → acme's well-known route (DESIGN §4.2/§4.3).
#[utoipa::path(
    post,
    path = "/acme/challenge/{id}",
    params(("id" = String, Path, description = "Challenge id")),
    responses(
        (status = 200, description = "Challenge marked ready (proxy mode: notifies the upstream)"),
        (status = 404, description = "Unknown challenge"),
        (status = 409, description = "Challenge not pending"),
    ),
    security(),
)]
pub async fn challenge_ready(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    AxumPath(challenge_id): AxumPath<String>,
) -> Response {
    // identity + binding (design §3.1 rules 1, 3).
    let caller = match issuance_caller(&state, &headers).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    // Local domains skip verification (the challenge target IS this
    // server's host network) - mark valid directly. External domains
    // notify the upstream CA; the key authorization was captured at
    // new-order time and is served from the bounded challenge map.

    // Find the authorization that contains this challenge
    let entries = match std::fs::read_dir(state.config.orders_dir()) {
        Ok(e) => e.filter_map(|e| e.ok()).collect::<Vec<_>>(),
        Err(_) => return (StatusCode::NOT_FOUND, "challenge not found").into_response(),
    };

    for entry in entries {
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.starts_with("authz-") {
            continue;
        }
        if let Ok(json) = std::fs::read_to_string(entry.path()) {
            if let Ok(mut authz) = serde_json::from_str::<AuthorizationRecord>(&json) {
                let challenge_idx = authz
                    .challenges
                    .iter()
                    .position(|c| c.id == challenge_id || c.url.ends_with(&challenge_id));
                if let Some(idx) = challenge_idx {
                    // only the workload that placed the order may
                    // signal its challenge (design §3.1 rule 3). The record
                    // id is untrusted, so the binding is the authorization.
                    if let Err(resp) = require_same_workload(&authz.workload, &caller) {
                        return resp;
                    }
                    {
                        let ch = &mut authz.challenges[idx];

                        // Check if this is a local order (DESIGN §4.1) -
                        // local orders short-circuit; external orders carry
                        // the upstream's token in the bounded map and are
                        // notified upstream. The classification folds in
                        // the force-internal override through the shared
                        // `Exposure::effective`.
                        if (is_builtin_local(&authz.identifier.value)
                            || state
                                .exposure
                                .classify(&authz.identifier.value)
                                .await
                                .effective(state.config.force_internal)
                                == sentin8::auth::workload_registry::Exposure::Internal)
                            && match state.upstream.as_ref() {
                                // No upstream at all: nothing can be pending.
                                None => true,
                                Some(u) => u.challenge_tokens.read().await.get(&ch.token).is_none(),
                            }
                        {
                            ch.status = "valid".into();
                            authz.status = "valid".into();
                        } else {
                            // External order - the mirror challenge was
                            // notified; translate into the upstream
                            // notify. The upstream target + kind ride the
                            // authz's LINKED order's RelayState - the
                            // mirror authz never carries an upstream
                            // URL (the fetcher only ever sees local
                            // URLs; its leak is closed). Both
                            // challenge kinds ride the SAME kid-mode
                            // POST-as-GET notify (the proof lives
                            // upstream-side: the well-known route for
                            // http-01, the TXT record for dns-01 - both
                            // published at new-order time).
                            let upstream_target = authz.order_id.clone().and_then(|oid| {
                                let path = state.config.orders_dir().join(format!("{oid}.json"));
                                let text = std::fs::read_to_string(path).ok()?;
                                let v: serde_json::Value = serde_json::from_str(&text).ok()?;
                                let url = v
                                    .get("upstream")?
                                    .get("challenge_url")?
                                    .as_str()?
                                    .to_string();
                                Some(url)
                            });
                            let Some(upstream_url) = upstream_target else {
                                return Json(serde_json::json!({
                                    "status": "invalid",
                                    "error": "external challenge missing its relay state",
                                }))
                                .into_response();
                            };
                            let Some(upstream) = state.upstream.as_ref() else {
                                return Json(serde_json::json!({
                                    "status": "invalid",
                                    "error": "no upstream relay configured",
                                }))
                                .into_response();
                            };
                            match upstream.notify_challenge(&upstream_url).await {
                                Ok(()) => {
                                    ch.status = "valid".into();
                                    authz.status = "valid".into();
                                }
                                Err(e) => {
                                    ch.status = "invalid".into();
                                    let path = state
                                        .config
                                        .orders_dir()
                                        .join(format!("authz-{}.json", authz.id));
                                    std::fs::write(&path, serde_json::to_string(&authz).unwrap())
                                        .ok();
                                    return Json(serde_json::json!({
                                        "status": "invalid",
                                        "error": e.to_string(),
                                    }))
                                    .into_response();
                                }
                            }
                        }
                    }
                    // Mutable borrow released - now serialize
                    let path = state
                        .config
                        .orders_dir()
                        .join(format!("authz-{}.json", authz.id));
                    std::fs::write(&path, serde_json::to_string(&authz).unwrap()).ok();
                    let url = authz.challenges[idx].url.clone();
                    return Json(serde_json::json!({
                        "status": "valid",
                        "url": url,
                    }))
                    .into_response();
                }
            }
        }
    }
    (StatusCode::NOT_FOUND, "challenge not found").into_response()
}

// ── Finalize + Certificate (RFC 8555 §7.1.3, §7.4) ───────────────────────

#[derive(Debug, Deserialize)]
/// Request body for order finalize.
pub struct FinalizeRequest {
    /// Base64url-encoded PKCS#10 CSR.
    pub csr: String,
}

/// `POST /acme/order/{id}/finalize` - submit the CSR and issue the
/// certificate (RFC 8555 §7.4). Local orders require a VALID
/// authorization (defense in depth - the challenge short-circuit set it;
/// an order that never proved control is never signed) and are signed
/// by the Intermediate CA; external orders are finalized upstream
/// through the relay and the certificate cached (DESIGN §4.2).
#[utoipa::path(
    post,
    path = "/acme/order/{id}/finalize",
    params(("id" = String, Path, description = "Order id")),
    responses(
        (status = 200, description = "Order finalized (CSR processed; platform-CA or upstream-signed chain)"),
        (status = 400, description = "Invalid CSR"),
        (status = 404, description = "Unknown order"),
        (status = 409, description = "Order not in ready state"),
    ),
    security(),
)]
pub async fn finalize_order(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    AxumPath(order_id): AxumPath<String>,
    Json(req): Json<FinalizeRequest>,
) -> Response {
    // identity + binding (design §3.1 rules 1, 3).
    let caller = match issuance_caller(&state, &headers).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    // the path id is untrusted; a non-record identifier is a 404.
    let order_path = match state.config.safe_order_path(&order_id) {
        Ok(p) => p,
        Err(_) => return (StatusCode::NOT_FOUND, "order not found").into_response(),
    };
    let order_json = match std::fs::read_to_string(&order_path) {
        Ok(j) => j,
        Err(_) => return (StatusCode::NOT_FOUND, "order not found").into_response(),
    };

    // Check if this is a proxy order (external domain)
    let parsed: serde_json::Value = match serde_json::from_str(&order_json) {
        Ok(v) => v,
        Err(_) => return (StatusCode::NOT_FOUND, "order not found").into_response(),
    };
    let is_proxy = parsed
        .get("is_proxy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let order: OrderRecord = parsed
        .get("order")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| serde_json::from_str(&order_json).unwrap());

    // the order belongs to the workload that placed it.
    if let Err(resp) = require_same_workload(&order.workload, &caller) {
        return resp;
    }

    if is_proxy {
        return relay_finalize_order(&state, &order_id, &order, &parsed).await;
    }

    // companion: a PLAIN record that is already `valid` with a
    // certificate is the ORDER-SITE reuse shape (§4.0a - the record the
    // reuse path returns at new-order). The fetcher's 4-step loop still
    // POSTs finalize; short-circuit the same idempotent answer instead of
    // falling into the local-branch re-derivation, which would 403 the
    // external identifier ("order is not local") and break the fetch -
    // found live on the first LE-production boot (2026-11-21).
    if order.status == "valid" {
        if let Some(cert_url) = &order.certificate {
            tracing::info!(order_id = %order_id, cert = %cert_url,
                "reuse-before-mint: finalize on an already-valid order returns the cached certificate");
            emit_event(
                &state,
                "sentin8:acme:order:finalized",
                serde_json::to_value(&order).unwrap_or_default(),
            )
            .await;
            return Json(order).into_response();
        }
    }

    let mut order = order;

    // Defense in depth (DESIGN §4.1 invariant 10): a LOCAL order signs
    // only after its authorization is valid - the platform CA must never
    // mint a cert for a name whose challenge was never satisfied.
    let authz_ok = order.authorizations.iter().all(|url| {
        let authz_id = url
            .rsplit('/')
            .next()
            .map(|id| id.to_string())
            .unwrap_or_default();
        let Ok(path) = state.config.safe_authz_path(&authz_id) else {
            return false;
        };
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<AuthorizationRecord>(&s).ok())
            .map(|a| a.status == "valid")
            .unwrap_or(false)
    });
    if !authz_ok {
        return (
            StatusCode::FORBIDDEN,
            "order authorization is not valid - complete the challenge first",
        )
            .into_response();
    }

    // Re-derive the classification (stored decision re-checked at
    // finalize - DESIGN §4.1). Finalize only ever signs internal orders;
    // external ones are fulfilled by the upstream and reach us already
    // signed. The classification folds in the force-internal override
    // through the shared `Exposure::effective`.
    let mut all_internal = true;
    for ident in &order.identifiers {
        let internal = is_builtin_local(&ident.value)
            || state
                .exposure
                .classify(&ident.value)
                .await
                .effective(state.config.force_internal)
                == sentin8::auth::workload_registry::Exposure::Internal;
        if !internal {
            all_internal = false;
            break;
        }
    }
    if !all_internal {
        return (
            StatusCode::FORBIDDEN,
            "order is not internal - external hostnames are signed by the upstream relay",
        )
            .into_response();
    }

    // Fleet-ownership re-check (DESIGN §4.1, defense in depth):
    // finalize must never sign for a name the fleet does not own, even if
    // an order record for one exists on disk.
    for ident in &order.identifiers {
        if !is_fleet_owned(&state, &ident.value).await {
            return (
                StatusCode::FORBIDDEN,
                format!(
                    "hostname {} is not owned by this fleet - local orders are limited to fleet hostnames",
                    ident.value
                ),
            )
                .into_response();
        }
    }

    // Decode the CSR (not used for signing - rcgen generates its own key)
    let _csr_der = match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&req.csr) {
        Ok(d) => d,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("invalid CSR: {e}")).into_response(),
    };

    // Extract domain from the order identifiers
    let domain = order
        .identifiers
        .iter()
        .find(|i| i.id_type == "dns")
        .map(|i| i.value.clone())
        .unwrap_or("unknown".to_string());

    // Generate a leaf certificate (local domain - direct signing)
    let san_names: Vec<String> = order
        .identifiers
        .iter()
        .filter(|i| i.id_type == "dns")
        .map(|i| i.value.clone())
        .collect();

    // Re-derive the certificate family at finalize (defense in depth,
    // DESIGN §4.1d): the plane decides, never the transport mode.
    let family = family_for(&state, &domain).await;
    let family_ca = state.family_ca(family);

    // Reuse-before-mint (DESIGN §4.0): when a non-revoked,
    // unexpired certificate for the SAME domain already exists in the
    // store, finalize the order against it - no new signing, no new cert
    // directory. The service plane persists its leaves and pre-warms at
    // boot, so restart/reset re-requests must be idempotent; without
    // reuse, every re-request minted a fresh leaf + directory
    // (52,761 dirs / 650 MB observed before this rule).
    if let Some((existing_id, _existing_domain)) = find_reusable_cert_for_family(
        &state.config,
        &domain,
        "local",
        Some(&order.workload),
        family,
    ) {
        tracing::info!(domain = %domain, cert_id = %existing_id, "reuse-before-mint: returning existing certificate");
        order.status = "valid".into();
        order.certificate = Some(format!("{}/acme/cert/{existing_id}", state.issuer));
        std::fs::write(&order_path, serde_json::to_string(&order).unwrap()).ok();
        emit_event(
            &state,
            "sentin8:acme:order:finalized",
            serde_json::to_value(&order).unwrap_or_default(),
        )
        .await;
        return Json(order).into_response();
    }

    let cert_id = Uuid::new_v4().to_string();
    let (cert_pem, key_pem) =
        match family_ca.sign_leaf(&domain, &san_names, state.config.leaf_cert_days) {
            Ok(c) => c,
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, format!("sign cert: {e}"))
                    .into_response()
            }
        };

    // sign_leaf already returns the full chain (leaf + intermediate + root).
    // Store it directly - no need to append the intermediate again.
    let full_chain: Vec<u8> = cert_pem;

    // Store the certificate (full chain) and key
    let cert_dir = state.config.cert_dir(&cert_id);
    std::fs::create_dir_all(&cert_dir).ok();
    std::fs::write(state.config.cert_path(&cert_id), &full_chain).ok();
    std::fs::write(state.config.cert_key_path(&cert_id), &key_pem).ok();

    // Write metadata (local signing)
    let meta = serde_json::json!({
        "domain": domain,
        "pq_mode": sentin8::config::pq_mode(),
        "family": family.as_str(),
        "issued_at": now_ts(),
        "expires_at": now_ts() + state.config.leaf_cert_days * 86400,
        "serial": cert_id,
        "revoked": false,
        "source": "local",
        // the provenance stamp the reuse scan keys on.
        "issuer": issuer_stamp(&state.config, "local"),
        // the ordering workload - reuse and download are scoped by it.
        "workload": order.workload,
    });
    std::fs::write(state.config.cert_meta_path(&cert_id), meta.to_string()).ok();

    // Update order
    order.status = "valid".into();
    order.certificate = Some(format!("{}/acme/cert/{cert_id}", state.issuer));
    std::fs::write(&order_path, serde_json::to_string(&order).unwrap()).ok();

    emit_event(
        &state,
        "sentin8:acme:order:finalized",
        serde_json::to_value(&order).unwrap_or_default(),
    )
    .await;
    Json(order).into_response()
}

// ── Certificate download (RFC 8555 §7.4.2) ───────────────────────────────

/// `GET /acme/cert/{id}` - download the certificate as a combined PEM
/// (chain, plus the private key for locally-issued certs so TLS can build
/// its `ServerConfig` from one artifact).
#[utoipa::path(
    get,
    path = "/acme/cert/{id}",
    params(("id" = String, Path, description = "Certificate cache id")),
    responses(
        (status = 200, description = "Certificate (chain; + private key for locally-issued certs)"),
        (status = 404, description = "Unknown certificate"),
    ),
    security(),
)]
pub async fn get_cert(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    AxumPath(cert_id): AxumPath<String>,
) -> Response {
    // identity + binding (design §3.1 rules 1, 3). Key delivery
    // reaches only the workload the leaf was issued to.
    let caller = match issuance_caller(&state, &headers).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    // the path id is untrusted; a non-record identifier is a 404.
    let cert_dir = match state.config.safe_cert_dir(&cert_id) {
        Ok(d) => d,
        Err(_) => return (StatusCode::NOT_FOUND, "certificate not found").into_response(),
    };
    // The leaf's metadata binds it to the workload that ordered it.
    if let Ok(meta_text) = std::fs::read_to_string(cert_dir.join("metadata.json")) {
        if let Ok(meta) = serde_json::from_str::<serde_json::Value>(&meta_text) {
            let owner = meta.get("workload").and_then(|v| v.as_str()).unwrap_or("");
            if let Err(resp) = require_same_workload(owner, &caller) {
                return resp;
            }
        }
    }
    let cert_path = cert_dir.join("cert.pem");
    let key_path = cert_dir.join("key.pem");
    match (
        std::fs::read_to_string(&cert_path),
        std::fs::read_to_string(&key_path),
    ) {
        (Ok(cert_pem), Ok(key_pem)) => {
            // Return both cert and key as a combined PEM for local domains.
            // TLS needs both to build the TLS ServerConfig.
            let combined = format!("{cert_pem}{key_pem}");
            (
                StatusCode::OK,
                [(
                    "Content-Type",
                    "application/pem-certificate-chain".to_string(),
                )],
                combined,
            )
                .into_response()
        }
        (Ok(cert_pem), Err(_)) => {
            // External domain - only cert (no key, as it was obtained from upstream)
            (
                StatusCode::OK,
                [(
                    "Content-Type",
                    "application/pem-certificate-chain".to_string(),
                )],
                cert_pem,
            )
                .into_response()
        }
        (Err(_), _) => (StatusCode::NOT_FOUND, "certificate not found").into_response(),
    }
}

// ── Order status ───────────────────────────────────────────────────────

/// `GET /acme/order/{id}` - fetch the order status.
#[utoipa::path(
    get,
    path = "/acme/order/{id}",
    params(("id" = String, Path, description = "Order id")),
    responses(
        (status = 200, description = "Order status (pending → ready → valid)"),
        (status = 404, description = "Unknown order"),
    ),
    security(),
)]
pub async fn get_order(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    AxumPath(order_id): AxumPath<String>,
) -> Response {
    // identity + binding (design §3.1 rules 1, 3).
    let caller = match issuance_caller(&state, &headers).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    // the path id is untrusted; a non-record identifier is a 404.
    let path = match state.config.safe_order_path(&order_id) {
        Ok(p) => p,
        Err(_) => return (StatusCode::NOT_FOUND, "order not found").into_response(),
    };
    let json = match std::fs::read_to_string(&path) {
        Ok(j) => j,
        Err(_) => return (StatusCode::NOT_FOUND, "order not found").into_response(),
    };
    // A proxy (relay) order embeds the order under `order`; a plain local
    // record is the order itself. Compare the bound workload either way.
    let owner = serde_json::from_str::<serde_json::Value>(&json)
        .ok()
        .and_then(|v| {
            v.get("order")
                .and_then(|o| o.get("workload"))
                .or_else(|| v.get("workload"))
                .and_then(|w| w.as_str())
                .map(String::from)
        })
        .unwrap_or_default();
    if let Err(resp) = require_same_workload(&owner, &caller) {
        return resp;
    }
    Json(json).into_response()
}

// ── CA download (public endpoints) ─────────────────────────────────────

/// `GET /v1/ca/root.crt` - download the Root CA certificate.
#[utoipa::path(
    get,
    operation_id = "ca.root",
    path = "/v1/ca/root.crt",
    responses(
        (status = 200, description = "Root CA PEM", content_type = "application/x-pem-file", body = String),
    ),
    tag = "acme",
)]
pub async fn get_root_ca(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let pem = state.family_ca(crate::ca::Family::Pq).root_ca_pem();
    (
        StatusCode::OK,
        [("Content-Type", "application/x-pem-file".to_string())],
        pem,
    )
}

/// `GET /v1/ca/intermediate.crt` - download the Intermediate CA certificate.
#[utoipa::path(
    get,
    operation_id = "ca.intermediate",
    path = "/v1/ca/intermediate.crt",
    responses(
        (status = 200, description = "Intermediate CA PEM", content_type = "application/x-pem-file", body = String),
    ),
    tag = "acme",
)]
pub async fn get_intermediate_ca(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let pem = state.family_ca(crate::ca::Family::Pq).intermediate_ca_pem();
    (
        StatusCode::OK,
        [("Content-Type", "application/x-pem-file".to_string())],
        pem,
    )
}

/// `GET /crl` - the intermediate CA's certificate revocation list (DER).
///
/// The mdoc DS certificate's CRL Distribution Point target (DESIGN
/// §9a.19x certificate-profile pass): the suite's
/// `FetchMdocDsCertificateCrl` fetches this with
/// `Accept: application/pkix-crl` and validates the ISO 18013-5 CRL
/// shape (a v2 CRL with the AKI + CRL Number extensions, no empty
/// revokedCertificates member, nextUpdate within 90 days).
#[utoipa::path(
    get,
    operation_id = "ca.crl",
    path = "/crl",
    responses(
        (status = 200, description = "Certificate revocation list (DER)", content_type = "application/pkix-crl"),
    ),
    security(),
)]
pub async fn get_crl(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.family_ca(crate::ca::Family::Edge).crl_der() {
        Ok(der) => (
            StatusCode::OK,
            [("Content-Type", "application/pkix-crl".to_string())],
            der,
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("CRL mint failed: {e}"),
        )
            .into_response(),
    }
}

// ── Client-certificate issuance ─────────────────────────────────────────

/// Request body for `POST /v1/client-cert`.
#[derive(Debug, Deserialize)]
pub struct ClientCertRequest {
    /// Common Name for the client certificate (conventionally the DCR
    /// service name, e.g. `fdx`, `bff`). MUST equal the caller token's
    /// `sub` (self-issuance only).
    pub service_name: String,
    /// Validity in days (default 30 - the workload identity's
    /// theft window; the m2m load path re-mints inside a 7-day window).
    #[serde(default)]
    pub days: Option<u64>,
}

/// Read the CURRENT captain enrollment record from the sealed file
/// (`{run_dir}/bootstrap-enrollment.json.enc`) - same derivation as
/// captain's `read_record`/`master_key` (`SENTIN8_BOOTSTRAP_MASTER_KEY`
/// falling back to `SENTIN8_AUTH_MASTER_KEY`). Returns `(secret, ts)` or
/// `(empty, 0)` when unreadable (fail-closed: the caller then falls back to
/// bearer verification).
fn current_enrollment_claim() -> (String, i64) {
    fn read() -> Option<(String, i64)> {
        use std::str::FromStr as _;
        let envelope =
            std::fs::read_to_string(sentin8::config::bootstrap::enrollment_record_path()).ok()?;
        let material = std::env::var("SENTIN8_BOOTSTRAP_MASTER_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("SENTIN8_AUTH_MASTER_KEY").ok())?;
        let key = sentin8::crypto::derive_key(material.as_bytes());
        let plaintext = sentin8::crypto::open_str(&key, &envelope).ok()?;
        let plaintext = String::from_utf8(plaintext).ok()?;
        let value: serde_json::Value = serde_json::from_str(&plaintext).ok()?;
        let secret = value["secret"].as_str()?.to_string();
        let ts = i64::from_str(&value["generated_at"].to_string()).ok()?;
        Some((secret, ts))
    }
    read().unwrap_or_else(|| (String::new(), 0))
}

/// Fleet enrollment verification (captain DESIGN §11.2, design §3.2).
///
/// Verify a caller's enrollment CLAIM for `service_type` against the
/// FLEET-published records (`captain:enrollment:{ip}`, TTL 120 - captain
/// re-publishes the current sealed record on every monitor tick). This is
/// the MULTI-HOST path: acme is a fleet singleton pinned to the base
/// machine, but a workload spawned on a provisioned machine still needs its
/// first-boot `m2m-*` mint - its captain published the record under the
/// machine's own key.
///
/// The comparison is constant-time and the claim is recomputed for the
/// presented service from the published record's secret - a claim for
/// another service never matches.
async fn fleet_enrollment_matches(claim: &str, service_type: &str, valkey_url: &str) -> bool {
    if claim.is_empty() || service_type.is_empty() {
        return false;
    }
    // The factory resolves the scheme itself (it REQUIRES valkeys:// -
    // group DESIGN.md §3.1); the normalize helper would strip the TLS
    // scheme down to plaintext and fail-closed at the gate, so pass the
    // configured URL through untouched.
    let url = valkey_url.trim().to_string();
    if url.is_empty() {
        return false;
    }
    // Certificate identity via Valkey GLIDE (group DESIGN.md §3.1): acme
    // reads the fleet-published enrollment records via its own workload
    // pair.
    let Ok(client) = sentin8::middleware::valkey_client(&url, "acme-cron").await else {
        return false;
    };
    use glide::AsyncCommands as _;
    let keys: Vec<String> = match client.keys("captain:enrollment:*").await {
        Ok(k) => k,
        Err(_) => return false,
    };
    for key in keys {
        let raw: Option<String> = client.get(&key).await.ok().flatten();
        let Some(json) = raw else { continue };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&json) else {
            continue;
        };
        let Some(published) = value.get("secret").and_then(|v| v.as_str()) else {
            continue;
        };
        let ts = value
            .get("generated_at")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if sentin8::config::bootstrap::claim_is_valid(published, ts)
            && sentin8::config::bootstrap::verify_claim(published, service_type, claim)
        {
            return true;
        }
    }
    false
}

/// Whether the requested client-certificate workload is owned by the claimed
/// service (design §3.2 rule 4).
///
/// A workload is owned by the service its registry record's `service_type`
/// names. `{service}` and `{service}-tls` (dash or colon spelling) are both
/// the service's own workloads. A registry miss is a `403` (fail-closed).
async fn workload_owned_by(state: &AppState, workload: &str, claimed_service: &str) -> bool {
    let claimed_dash = sentin8::config::service_dash_form(
        &sentin8::config::canonical_service_type(claimed_service),
    );
    // The `{service}` and `{service}-tls` identities are the service's own.
    let workload_dash = sentin8::config::service_dash_form(
        &sentin8::config::canonical_service_type(workload.trim_end_matches("-tls")),
    );
    if workload_dash == claimed_dash {
        return true;
    }
    // Otherwise the registry record decides the owner.
    match state.workloads.get(workload).await {
        Some(rec) => {
            sentin8::config::service_dash_form(&sentin8::config::canonical_service_type(
                &rec.service_type,
            )) == claimed_dash
        }
        None => false,
    }
}

/// `POST /v1/client-cert` - mint an mTLS client certificate.
///
/// GUARDED: the caller must present a Sentin8:Auth token verifying against
/// the platform JWKS, and its `sub` must equal the requested `service_name`
/// - a workload can only mint a certificate for its own registered name.
///
/// The response (combined PEM: leaf chain + private key) is returned **once**
/// - the key is not persisted server-side; the caller persists it in its own
/// credential cache. The certificate is recorded in Acme's cert store so the
/// admin UI can list/revoke it.
#[utoipa::path(
    post,
    operation_id = "client_cert.issue",
    path = "/v1/client-cert",
    security(("sentin8:acme:clientcert:issue" = [])),
    responses(
        (status = 200, description = "Combined PEM (leaf chain + key)", content_type = "application/x-pem-file", body = String),
        (status = 400, description = "invalid service_name"),
        (status = 401, description = "missing/invalid bearer token"),
        (status = 403, description = "sub does not match the requested service_name"),
    ),
    tag = "acme",
)]
pub async fn issue_client_cert(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ClientCertRequest>,
) -> Response {
    let service_name = req.service_name.trim();
    if service_name.is_empty()
        || !service_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ':')
    {
        return (StatusCode::BAD_REQUEST, "invalid service_name").into_response();
    }
    // Workload-identity mint hygiene (auth DESIGN §4.3f security-posture
    // review 2026-10-07): the default is 30 days - the certificate IS the
    // machine identity, and a year-long theft window (bounded only by the
    // registry map's `enabled` flag, which requires NOTICING the theft) is
    // longer than any dev/ops rotation cadence needs. The m2m load path
    // re-mints inside a 7-day renewal window, so a fleet never runs on an
    // expiring identity.
    // (design §3.2 rule 5): `days` is clamped to the configured leaf
    // lifetime on every admission channel - a caller-chosen year-long
    // workload identity is not a configuration option.
    let leaf_lifetime = state.config.leaf_cert_days.max(1);
    let days = req.days.unwrap_or(30).clamp(1, leaf_lifetime);
    let cn = format!("m2m-{service_name}");

    // GUARDED issuance - three admission channels, each independently
    // authenticated:
    //
    // (a) BOOTSTRAP ENROLLMENT - a first-boot workload holds no cert and
    //     no token (the very cycle this endpoint exists to break), so it
    //     presents the `X-Sentin8-Bootstrap-Enrollment` CLAIM that CAPTAIN
    //     derived for this service at spawn time (design §3.2). The claim
    //     is `HMAC-SHA256(secret, "sentin8-enroll-v1|" + service_type)`;
    //     acme recomputes it from its own current record and compares in
    //     constant time. It can mint ONLY `m2m-*` client certs (never TLS
    //     server certs), and only workloads the claimed service owns.
    //     Logged at warn so enrollment mints are always visible in the
    //     audit trail.
    // (b) SELF-ISSUANCE - the caller presents a Sentin8:Auth bearer whose
    //     `sub` equals the requested `service_name` (M2M tokens carry the
    //     client_name in `sub`): a workload re-issuing its own identity.
    // (c) ENROLL/OPERATOR - the bearer carries the
    //     `sentin8:acme:clientcert:issue` scope (the platform vocabulary
    //     scope; never in a grant row): `sentin8-cli vertical enroll` can
    //     provision any declared workload's initial certificate.
    let bootstrap_claim = headers
        .get("x-sentin8-bootstrap-enrollment")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // The service the claim is scoped to (design §3.2 rule 1). A body
    // `service_name` that names a workload outside that service's ownership
    // is refused below.
    let bootstrap_service = headers
        .get("x-sentin8-bootstrap-service")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    // The caller's claim is verified against the CURRENT captain record,
    // read fresh from disk per request - NOT against this process's
    // spawn-time env copy: an env snapshot goes stale after the record
    // TTL while the fleet is still converging. Captain re-seals the record
    // file at every regeneration and it is readable by this service (0600,
    // master-key sealed), so the file IS the authoritative current record.
    let current_record = current_enrollment_claim();
    // Freshness is anchored on the RECORD's timestamp (captain re-stamps it
    // on every TTL expiry, so the file is always current).
    let mut bootstrap_ok = !current_record.0.is_empty()
        && !bootstrap_service.is_empty()
        && sentin8::config::bootstrap::claim_is_valid(&current_record.0, current_record.1)
        && sentin8::config::bootstrap::verify_claim(
            &current_record.0,
            &bootstrap_service,
            &bootstrap_claim,
        );
    // (captain DESIGN §11.2): the multi-host miss path - the local record
    // says no (acme pinned on machine A, workload spawned on machine B), so
    // verify the claim against the fleet-published records before falling
    // back to bearer.
    if !bootstrap_ok && !bootstrap_claim.is_empty() && !bootstrap_service.is_empty() {
        bootstrap_ok = fleet_enrollment_matches(
            &bootstrap_claim,
            &bootstrap_service,
            &state.config.valkey_url,
        )
        .await;
        if bootstrap_ok {
            tracing::warn!(
                service_name = %service_name,
                "acme: enrollment claim verified via the FLEET record (multi-host first-boot)"
            );
        }
    }
    // Name authorization (design §3.2 rule 4): the requested workload must
    // be owned by the claimed service. A registry miss is 403 (fail-closed).
    if bootstrap_ok && !workload_owned_by(&state, &service_name, &bootstrap_service).await {
        tracing::warn!(
            service_name = %service_name,
            claimed_service = %bootstrap_service,
            "acme: enrollment claim refused - the workload is not owned by the claimed service"
        );
        return (
            StatusCode::FORBIDDEN,
            "client-cert issuance denied: the requested workload is not owned by the claimed service",
        )
            .into_response();
    }

    let auth = if bootstrap_ok {
        None
    } else {
        match sentin8::auth::client::verify_bearer_token(&state.config.auth_client, &headers).await
        {
            Ok(a) => Some(a),
            Err((status, msg)) => {
                tracing::warn!(status = %status, error = %msg, "acme: client-cert issuance denied (token verification)");
                return (status, format!("client-cert issuance denied: {msg}")).into_response();
            }
        }
    };

    if bootstrap_ok {
        // Enrollment channel: mint client certs only (kind "client"), never
        // server leafs - the CN prefix is the scope boundary.
        tracing::warn!(
            service_name = %service_name,
            cn = %cn,
            "acme: client certificate issued via BOOTSTRAP ENROLLMENT channel"
        );
    } else {
        let auth = auth.expect("auth present when the bootstrap claim failed");
        // Either the caller IS the workload (sub == service_name) or it
        // carries the issuance scope (enroll/operator identity).
        let enrollment_bypass = auth.has_scope("sentin8:acme:clientcert:issue");
        if auth.sub() != service_name && !enrollment_bypass {
            tracing::warn!(
                sub = %auth.sub(),
                requested = %service_name,
                "acme: client-cert issuance denied - sub does not match the requested service_name and the caller lacks the issuance scope"
            );
            return (
                StatusCode::FORBIDDEN,
                "client-cert issuance denied: a workload may only mint a certificate for its own registered name",
            )
                .into_response();
        }
    }

    // Client certificates are workload mTLS identity - an internal plane,
    // so they are always minted from the PQ family (DESIGN §4.1d).
    let ca_pq = state.family_ca(crate::ca::Family::Pq);
    let (cert_pem, key_pem) = match ca_pq.sign_client_leaf(&cn, days) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("sign client cert: {e}"),
            )
                .into_response()
        }
    };

    // Record the certificate for admin-UI listing/revocation (key NOT stored).
    let cert_id = Uuid::new_v4().to_string();
    let cert_dir = state.config.cert_dir(&cert_id);
    std::fs::create_dir_all(&cert_dir).ok();
    std::fs::write(state.config.cert_path(&cert_id), &cert_pem).ok();
    let meta = serde_json::json!({
        "domain": cn,
        "kind": "client",
        "pq_mode": sentin8::config::pq_mode(),
        "family": crate::ca::Family::Pq.as_str(),
        "issued_at": now_ts(),
        "expires_at": now_ts() + days * 86400,
        "serial": cert_id,
        "revoked": false,
        "source": "client-cert",
    });
    std::fs::write(state.config.cert_meta_path(&cert_id), meta.to_string()).ok();

    emit_event(
        &state,
        "sentin8:acme:clientcert:issued",
        serde_json::json!({ "service_name": service_name, "cn": cn, "cert_id": cert_id }),
    )
    .await;

    tracing::info!(service_name, cn = %cn, "acme: client certificate issued");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&cert_pem),
        String::from_utf8_lossy(&key_pem)
    );
    (
        StatusCode::OK,
        [("Content-Type", "application/x-pem-file".to_string())],
        combined,
    )
        .into_response()
}

// ── Helpers ────────────────────────────────────────────────────────────

/// Whether a hostname is a built-in internal form (acme DESIGN §4.1).
///
/// Loopback, `.localhost`, `.local`, and RFC 1918 literals are always
/// signed by the platform CA - they cannot be publicly validated, so no
/// exposure declaration is consulted for them. Delegates to the shared
/// predicate in `sentin8-config` so acme and the TLS resolver
/// cannot drift.
pub fn is_builtin_local(domain: &str) -> bool {
    sentin8::config::is_builtin_local(domain)
}

/// The certificate family a hostname is minted under (DESIGN §4.1d).
///
/// The selector asks "does this name have an unmanaged browser peer": an
/// `External` exposure, or a browser-reached service (`sentin8:auth`,
/// `sentin8:bff`, `sentin8:web`, `sentin8:app`, `sentin8:dash` - the entry
/// points a browser visits). Everything else is an internal identity and
/// gets the `pq` chain. An unresolvable hostname fails to the internal
/// default (`pq`), never to the weaker edge chain.
pub async fn family_for(state: &AppState, hostname: &str) -> crate::ca::Family {
    use crate::ca::Family;
    let exposure = state
        .exposure
        .classify(hostname)
        .await
        .effective(sentinel_force_internal());
    if matches!(
        exposure,
        sentin8::auth::workload_registry::Exposure::External
    ) {
        return Family::Edge;
    }
    // A built-in local name (localhost, *.local, RFC 1918) has no browser
    // peer outside the box that already trusts the platform CA.
    if is_builtin_local(hostname) {
        return Family::Pq;
    }
    // Platform-plane hostnames resolve with zero I/O through the static
    // mapping; tenant/app hostnames resolve through the Sys owner API.
    match state.hosts.resolve(hostname).await {
        Some(m) if is_browser_reached_service(&m.service) => Family::Edge,
        _ => Family::Pq,
    }
}

/// The force-internal override, read once so the selector and ACME's
/// classification agree.
fn sentinel_force_internal() -> bool {
    sentin8::config::acme_force_internal()
}

/// Whether a resolved service is one an unmanaged browser visits directly.
/// Delegates to the shared predicate so the signer and any other plane
/// reader cannot drift (acme DESIGN §4.1d).
fn is_browser_reached_service(service: &str) -> bool {
    sentin8::config::is_browser_reached_service(service)
}

/// Whether the fleet OWNS `hostname` - the precondition for signing a
/// local order (DESIGN §4.1).
///
/// A name is fleet-owned when it is a built-in local form, a hostname
/// inside the configured `SENTIN8_DOMAIN` namespace (the fleet controls
/// that zone, including every tenant/org/app hostname under it), or a
/// hostname the Sys owner API resolves (`GET /v1/resolve/hostname` - a
/// tenant env on a custom org domain such as an app's own domain). An
/// arbitrary external name (an SNI such as `ramamo.com`) is NOT owned and
/// is refused instead of being signed.
pub async fn is_fleet_owned(state: &AppState, hostname: &str) -> bool {
    if sentin8::config::is_builtin_local(hostname) {
        return true;
    }
    if sentin8::config::is_fleet_hostname(hostname, &state.config.sentin8_domain) {
        return true;
    }
    state.hosts.resolve(hostname).await.is_some()
}

fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A `401` response: the caller presented no verified workload certificate.
fn unauthorized(detail: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "type": "urn:ietf:params:acme:error:unauthorized",
            "detail": detail,
        })),
    )
        .into_response()
}

/// A `403` response: the caller is authenticated but not entitled.
fn forbidden(detail: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "type": "urn:ietf:params:acme:error:unauthorized",
            "detail": detail,
        })),
    )
        .into_response()
}

/// The caller identity + entitlement gate shared by every issuance route
/// (design §3.1 rules 1, 2, 3).
///
/// Returns the caller's workload name on success; an `Err` response (401 or
/// 403) otherwise.
async fn issuance_caller(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<String, Response> {
    let Some(workload) = crate::issuance::caller_workload(headers) else {
        return Err(unauthorized("a verified workload certificate is required"));
    };
    if let Some(rec) = state.workloads.get(&workload).await {
        if !rec.enabled {
            return Err(forbidden("this workload is disabled"));
        }
    }
    Ok(workload)
}

/// Enforce the order record's workload binding: `record.workload` must equal
/// the caller (design §3.1 rule 3). A record with no binding (`""`, a
/// pre-binding record) is refused too - the binding is a required field from
/// the target state on.
fn require_same_workload(record_workload: &str, caller: &str) -> Result<(), Response> {
    if record_workload == caller {
        Ok(())
    } else {
        Err(forbidden("this resource belongs to another workload"))
    }
}

fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The provenance stamp a certificate carries in `metadata.json`
/// `local` for a platform-CA leaf, `upstream:{env}` for one a
/// public CA issued, where `{env}` is [`AcmeConfig::issuer_env`]
/// (`staging`/`production`/`custom-{host}`).
///
/// `source` alone was a binary (`local`/`upstream`) with no record of
/// WHICH directory issued a leaf, so a staging leaf satisfied a production
/// order and vice versa - the reuse scan returned a certificate the
/// active issuer never minted.
fn issuer_stamp(config: &crate::config::AcmeConfig, source: &str) -> String {
    if source == "upstream" {
        format!("upstream:{}", config.issuer_env())
    } else {
        source.to_string()
    }
}

/// The provenance stamp of an EXISTING metadata record, backfilling the
/// legacy shape.
///
/// Records written before `issuer` existed carry only `source`. Every
/// `source:"upstream"` leaf in a legacy store was minted by whichever
/// directory the process was configured against at the time - and the only
/// upstream that ever ran before this field existed was Let's Encrypt
/// production (its account kid is the persisted `acme-v02` one). So an
/// upstream leaf without `issuer` backfills to `upstream:production`
/// rather than being silently treated as matching any directory.
fn metadata_issuer_stamp(meta: &serde_json::Value) -> String {
    if let Some(stamp) = meta.get("issuer").and_then(|i| i.as_str()) {
        return stamp.to_string();
    }
    match meta
        .get("source")
        .and_then(|s| s.as_str())
        .unwrap_or("local")
    {
        "upstream" => "upstream:production".to_string(),
        other => other.to_string(),
    }
}

/// Reuse-before-mint lookup (DESIGN §4.0): find the newest
/// non-revoked, unexpired certificate in the store whose `domain`
/// matches exactly and whose `pq_mode` matches the ACTIVE transport
/// posture. Returns `(cert_id, domain)` on a hit.
///
/// The scan reads only `metadata.json` files (small, no PEM parse) and
/// returns the NEWEST hit by `issued_at` so repeated reuses converge on
/// one certificate per domain instead of rotating among stale twins.
/// A store without a match costs one directory walk. The `pq_mode`
/// filter is the metadata-level defense: the per-mode data dir already
/// isolates the stores (a foreign leaf is normally unreachable), but a
/// hand-copied directory or a pre-PQCA store would otherwise resurface
/// a foreign-family leaf - the filter rejects it and forces a fresh
/// mint. Records WITHOUT a `pq_mode` (legacy stores) are treated as
/// `classical` - the only posture that predated the field.
///
/// the stamp filter extends the same defense one level
/// deeper - an `upstream:staging` leaf never satisfies a
/// `upstream:production` order, so a directory switch behaves exactly
/// like a posture switch.
///
/// Public so the isolation rule is directly testable (the decision is a
/// pure store scan; the caller's order path is a thin wrapper over it).
pub fn find_reusable_cert(
    config: &crate::config::AcmeConfig,
    domain: &str,
    required_source: &str,
) -> Option<(String, String)> {
    find_reusable_cert_for(config, domain, required_source, None)
}

/// The certificate family a stored leaf was minted under (DESIGN §4.1d).
///
/// A record carrying `family` uses it; a legacy record (no `family`) is
/// derived from its `source`/`pq_mode`: an upstream leaf is always `edge`,
/// a local leaf is `pq` unless its posture stamp says `classical`.
fn record_family(meta: &serde_json::Value) -> crate::ca::Family {
    if let Some(f) = meta.get("family").and_then(|v| v.as_str()) {
        return crate::ca::Family::parse(f);
    }
    let source = meta.get("source").and_then(|s| s.as_str()).unwrap_or("local");
    if source == "upstream" {
        return crate::ca::Family::Edge;
    }
    let mode = meta.get("pq_mode").and_then(|m| m.as_str()).unwrap_or("exclusive");
    if mode == "classical" {
        crate::ca::Family::Edge
    } else {
        crate::ca::Family::Pq
    }
}

/// [`find_reusable_cert`] scoped to a workload (design §3.1 rule 4): an
/// existing leaf answers an order only when its metadata `workload` equals
/// the caller. Instances of one service keep sharing a leaf; two different
/// workloads never share a private key.
pub fn find_reusable_cert_for(
    config: &crate::config::AcmeConfig,
    domain: &str,
    required_source: &str,
    workload: Option<&str>,
) -> Option<(String, String)> {
    let family = if required_source == "upstream" {
        crate::ca::Family::Edge
    } else {
        crate::ca::Family::Pq
    };
    find_reusable_cert_for_family(config, domain, required_source, workload, family)
}

/// [`find_reusable_cert_for`] scoped to a certificate FAMILY (DESIGN §4.1d):
/// a leaf minted for one plane never answers an order for the other.
pub fn find_reusable_cert_for_family(
    config: &crate::config::AcmeConfig,
    domain: &str,
    required_source: &str,
    workload: Option<&str>,
    required_family: crate::ca::Family,
) -> Option<(String, String)> {
    let now = now_ts();
    let required_stamp = issuer_stamp(config, required_source);
    let dir = config.certs_dir();
    let mut best: Option<(u64, String)> = None;
    for entry in std::fs::read_dir(&dir).ok()?.flatten() {
        let meta_path = entry.path().join("metadata.json");
        let Ok(text) = std::fs::read_to_string(&meta_path) else {
            continue;
        };
        let Ok(meta) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        if meta.get("domain").and_then(|d| d.as_str()) != Some(domain) {
            continue;
        }
        if record_family(&meta) != required_family {
            continue; // minted for the other plane - never reused
        }
        // Issuer-checked reuse a cert only ends an
        // order of its OWN source AND its own directory. After a
        // platform->public mode flip the domain already carries a live
        // PLATFORM-CA leaf; a cross-source hit would silently return it and
        // the "LE-issued" expectation would die exactly where the fleet
        // state was mixed. The same argument applies one level down: after
        // a staging->production switch a live staging leaf must not answer
        // a production order (its chain is not publicly trusted).
        if metadata_issuer_stamp(&meta) != required_stamp {
            continue;
        }
        if meta
            .get("revoked")
            .and_then(|r| r.as_bool())
            .unwrap_or(false)
        {
            continue; // a revoked cert is never reused - force a fresh mint
        }
        // reuse is scoped by workload - a leaf is shared within one
        // workload's instances only (design §3.1 rule 4).
        if let Some(w) = workload {
            let owner = meta.get("workload").and_then(|v| v.as_str()).unwrap_or("");
            if owner != w {
                continue;
            }
        }
        let issued_at = meta.get("issued_at").and_then(|v| v.as_u64()).unwrap_or(0);
        let expires_at = meta.get("expires_at").and_then(|v| v.as_u64()).unwrap_or(0);
        if expires_at <= now {
            continue; // expired - not reusable
        }
        let Some(cert_id) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        match &best {
            Some((best_issued, _)) if *best_issued >= issued_at => {}
            _ => best = Some((issued_at, cert_id)),
        }
    }
    best.map(|(_, id)| (id, domain.to_string()))
}

// ── Upstream relay (acme DESIGN.md §4.2) ──────────────────────
//
// For external domains, acme relays orders to a public ACME provider
// (Let's Encrypt / ZeroSSL) through the standards-compliant client in
// `crate::upstream` - JWS-signed requests, a persisted account, real
// CSR, http-01 key authorizations served from the bounded map, and the
// issued chain cached locally.

/// The persisted relay state of an external order - embedded in the local
/// order record's JSON under `upstream` (the shape `finalize_order` reads).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayState {
    /// The upstream order (URLs, status, certificate URL).
    pub order: crate::upstream::UpstreamOrder,
    /// The upstream's challenge token (map key in
    /// `upstream.challenge_tokens` for http-01; the dns-01 TXT clear
    /// target key for dns-01).
    pub token: String,
    /// The upstream's challenge URL (kid-mode notify target).
    pub challenge_url: String,
    /// The challenge kind the order drives (DESIGN §4.2b) -
    /// selected by identifier shape at new-order; the mirror authz's
    /// `challenge_ready` reads it to route the notify (both kinds ride
    /// the same kid-mode POST-as-GET).
    #[serde(default = "default_http01")]
    pub challenge_type: crate::upstream::ChallengeKind,
}

/// Serde default for `RelayState::challenge_type` - http-01 is the
/// legacy record shape's implicit kind (pre-CERTWILD-1 records carry no
/// field).
fn default_http01() -> crate::upstream::ChallengeKind {
    crate::upstream::ChallengeKind::Http01
}

/// Relay a new external order to the upstream CA (DESIGN §4.2). Creates
/// the local order + authz mirrors the `sentin8-tls` client drives; the
/// http-01 key authorization is captured in the bounded map at this
/// point, ready for the upstream's validator fetch.
async fn relay_new_order(state: &Arc<AppState>, req: &NewOrderRequest, workload: &str) -> Response {
    let Some(identifier) = req.identifiers.first() else {
        return (StatusCode::BAD_REQUEST, "no identifiers").into_response();
    };
    let domain = identifier.value.clone();

    // Reuse-before-mint at the ORDER site (DESIGN §4.0a):
    // a live cached upstream leaf ends the order HERE - no upstream
    // newOrder, no account trip. A public CA counts rate limits at
    // newOrder (300/account/3h + the GLOBAL 50/registered-domain/week),
    // so a failed-fetch retry loop that re-orders before finalize's
    // reuse can catch it drains both (found live: 1920 upstream orders
    // in one afternoon, the retry shape behind them).
    if let Some((existing_id, _)) =
        find_reusable_cert_for(&state.config, &domain, "upstream", Some(workload))
    {
        tracing::info!(domain = %domain, cert_id = %existing_id,
            "reuse-before-mint: external order served from the cached certificate (no upstream newOrder)");
        let order_id = Uuid::new_v4().to_string();
        let authz_id = Uuid::new_v4().to_string();
        let base = format!("{}/acme", state.issuer);
        let order = OrderRecord {
            id: order_id.clone(),
            // `valid` is REQUIRED here: the tls fetcher's 4-step loop
            // reads this record, POSTs finalize (which rides the
            // final-site reuse path, idempotent) and downloads the
            // cached PEM - a `pending` status would make the fetcher
            // poll forever. The order mirrors the finalize-side reuse
            // 200 shape, just returned at creation time.
            status: "valid".into(),
            identifiers: req.identifiers.clone(),
            authorizations: vec![format!("{base}/authz/{authz_id}")],
            finalize: format!("{base}/order/{order_id}/finalize"),
            certificate: Some(format!("{base}/cert/{existing_id}")),
            created_at: now_ts(),
            workload: workload.to_string(),
            family: crate::ca::Family::Edge.as_str().to_string(),
        };
        let authz = AuthorizationRecord {
            id: authz_id.clone(),
            identifier: Identifier {
                id_type: "dns".into(),
                value: domain.clone(),
            },
            status: "valid".into(),
            challenges: vec![ChallengeRecord {
                id: Uuid::new_v4().to_string(),
                challenge_type: "http-01".into(),
                status: "valid".into(),
                token: generate_nonce(),
                url: format!("{base}/challenge/{}", Uuid::new_v4()),
            }],
            order_id: Some(order_id.clone()),
            workload: workload.to_string(),
        };
        let order_path = state.config.orders_dir().join(format!("{order_id}.json"));
        std::fs::write(&order_path, serde_json::to_string(&order).unwrap()).ok();
        let authz_path = state
            .config
            .orders_dir()
            .join(format!("authz-{authz_id}.json"));
        std::fs::write(&authz_path, serde_json::to_string(&authz).unwrap()).ok();
        emit_event(
            state,
            "sentin8:acme:order:created",
            serde_json::to_value(&order).unwrap_or_default(),
        )
        .await;
        return (
            StatusCode::CREATED,
            [
                ("Location", format!("{base}/order/{order_id}")),
                ("Content-Type", "application/json".to_string()),
            ],
            Json(order),
        )
            .into_response();
    }

    // Fail-closed shape gate (DESIGN §4.2b): a wildcard
    // identifier without a DNS provider can never validate - reject at
    // the order site, not mid-challenge.
    if state.config.requires_dns01(&domain) && !state.config.dns01_configured() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                "detail": "wildcard identifiers require the dns-01 challenge but no DNS provider is configured (SENTIN8_ACME_DNS_PROVIDER/SENTIN8_ACME_DNS_API_TOKEN/SENTIN8_ACME_DNS_ZONE)",
            })),
        )
            .into_response();
    }

    // Outbound issuance budget (DESIGN §4.2c). Placed AFTER
    // the reuse lookup: a cached leaf ends the order without touching the
    // upstream, so it must never consume budget. Everything below this
    // point is a real public-CA order, and the budget is what stops a
    // retry storm from draining Let's Encrypt's 50/registered-domain/week
    // allowance - a limit the exposure map says nothing about.
    if let Err(refusal) = crate::budget::admit(
        &state.config.valkey_url,
        "sentin8:acme",
        &domain,
        state.config.budget,
    )
    .await
    {
        tracing::warn!(
            domain = %domain,
            window = refusal.window.as_str(),
            retry_after = refusal.retry_after,
            "acme: upstream order refused by the issuance budget"
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(
                axum::http::header::RETRY_AFTER,
                refusal.retry_after.to_string(),
            )],
            Json(serde_json::json!({
                "type": "urn:ietf:params:acme:error:rateLimited",
                "detail": format!(
                    "upstream issuance budget exhausted for this {} window - retry after {}s",
                    refusal.window.as_str(),
                    refusal.retry_after
                ),
            })),
        )
            .into_response();
    }

    let (upstream_order, token, challenge_url, challenge_type) = match state
        .upstream
        .as_ref()
        .expect("upstream relay gated at new-order")
        .new_order(&domain)
        .await
    {
        Ok(t) => t,
        Err(crate::upstream::UpstreamError::Rejected(detail)) => {
            // The CA's own answer outranks the local arithmetic: park
            // ALL upstream ordering so the window cannot be probed
            // again while it is closed.
            if crate::budget::is_rate_limited(&detail) {
                crate::budget::note_rate_limited(
                    &state.config.valkey_url,
                    "sentin8:acme",
                    crate::budget::RATE_LIMIT_COOLDOWN_S,
                )
                .await;
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(
                        axum::http::header::RETRY_AFTER,
                        crate::budget::RATE_LIMIT_COOLDOWN_S.to_string(),
                    )],
                    Json(serde_json::json!({
                        "type": "urn:ietf:params:acme:error:rateLimited",
                        "detail": "upstream CA rate-limited this account/domain - ordering parked",
                    })),
                )
                    .into_response();
            }
            return (StatusCode::BAD_REQUEST, detail).into_response();
        }
        Err(crate::upstream::UpstreamError::Unreachable(detail)) => {
            return (StatusCode::BAD_GATEWAY, detail).into_response()
        }
    };

    let order_id = Uuid::new_v4().to_string();
    let authz_id = Uuid::new_v4().to_string();
    let base = format!("{}/acme", state.issuer);

    let order = OrderRecord {
        id: order_id.clone(),
        status: "pending".into(),
        identifiers: req.identifiers.clone(),
        authorizations: vec![format!("{base}/authz/{authz_id}")],
        finalize: format!("{base}/order/{order_id}/finalize"),
        certificate: None,
        created_at: now_ts(),
        workload: workload.to_string(),
        // Upstream-relayed order: the edge plane (browser-reached).
        family: crate::ca::Family::Edge.as_str().to_string(),
    };

    // Store order with the relay state (is_proxy drives finalize routing).
    let relay = RelayState {
        order: upstream_order,
        token: token.clone(),
        challenge_url: challenge_url.clone(),
        challenge_type,
    };
    let order_path = state.config.orders_dir().join(format!("{order_id}.json"));
    let order_with_upstream = serde_json::json!({
        "order": &order,
        "upstream": relay,
        "is_proxy": true,
    });
    std::fs::write(&order_path, order_with_upstream.to_string()).ok();

    // Create a local authorization mirroring the external challenge.
    // The mirror carries a LOCAL challenge URL (the same shape as any
    // local order) - the tls crate's generic 4-step loop gets
    // authz -> local challenge URL and notifies ACME, and ONLY acme's
    // challenge_ready speaks the upstream protocol. Storing the
    // upstream's own challenge URL here leaked it to the fetcher, whose
    // unsigned POST then hit LE directly ("Unable to validate JWS",
    // live finding). The upstream notify target rides the
    // order record's RelayState (relay.challenge_url).
    let local_challenge_id = Uuid::new_v4().to_string();
    let authz = AuthorizationRecord {
        id: authz_id.clone(),
        identifier: identifier.clone(),
        status: "pending".into(),
        challenges: vec![ChallengeRecord {
            id: local_challenge_id.clone(),
            challenge_type: challenge_type.wire().into(),
            status: "pending".into(),
            token: token.clone(),
            url: format!("{base}/challenge/{local_challenge_id}"),
        }],
        order_id: Some(order_id.clone()),
        workload: workload.to_string(),
    };
    let authz_path = state
        .config
        .orders_dir()
        .join(format!("authz-{authz_id}.json"));
    std::fs::write(&authz_path, serde_json::to_string(&authz).unwrap()).ok();

    let location = format!("{base}/order/{order_id}");
    (
        StatusCode::CREATED,
        [
            ("Location", location),
            ("Content-Type", "application/json".to_string()),
        ],
        Json(order),
    )
        .into_response()
}

/// Relay the finalize for an external order: real CSR upstream → poll →
/// download the chain → cache it locally under `certificates/{id}`
/// (`source: "upstream"`). The CSR's private key is persisted next to the
/// certificate (acme owns it - the caller's placeholder is never used).
async fn relay_finalize_order(
    state: &Arc<AppState>,
    order_id: &str,
    order: &OrderRecord,
    parsed: &serde_json::Value,
) -> Response {
    let relay: RelayState = match parsed
        .get("upstream")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .ok()
        .flatten()
    {
        Some(r) => r,
        None => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "external order missing upstream relay state",
            )
                .into_response()
        }
    };
    let domain = order
        .identifiers
        .iter()
        .find(|i| i.id_type == "dns")
        .map(|i| i.value.clone())
        .unwrap_or_default();

    // Reuse-before-mint for EXTERNAL orders (DESIGN 4.1/4.2):
    // the same rule the local finalize applies, extended to upstream
    // certs. A live, non-revoked cert for the SAME domain ends the
    // order against the cache - a public CA's issuance rate limits are
    // per-domain-per-week, so a fleet restart burning a fresh LE order
    // for an existing valid leaf is the failure mode this prevents.
    if let Some((existing_id, _existing_domain)) =
        find_reusable_cert_for(&state.config, &domain, "upstream", Some(&order.workload))
    {
        tracing::info!(domain = %domain, cert_id = %existing_id,
            "reuse-before-mint: external order returns the cached certificate");
        let cert_id_str = existing_id.clone();
        let updated_order = OrderRecord {
            id: order.id.clone(),
            status: "valid".into(),
            identifiers: order.identifiers.clone(),
            authorizations: order.authorizations.clone(),
            finalize: order.finalize.clone(),
            certificate: Some(format!("{}/acme/cert/{}", state.issuer, cert_id_str)),
            created_at: order.created_at,
            workload: order.workload.clone(),
            family: crate::ca::Family::Edge.as_str().to_string(),
        };
        let order_path = state.config.orders_dir().join(format!("{}.json", order.id));
        std::fs::write(
            &order_path,
            serde_json::json!({
                "order": &updated_order,
                "upstream": parsed.get("upstream").cloned().unwrap_or(serde_json::Value::Null),
                "is_proxy": true,
            })
            .to_string(),
        )
        .ok();
        emit_event(
            state,
            "sentin8:acme:order:finalized",
            serde_json::to_value(&updated_order).unwrap_or_default(),
        )
        .await;
        return Json(updated_order).into_response();
    }

    // Finalize with a real CSR; persist the CSR key alongside the account.
    // The proof token SURVIVES a failed finalize unless the upstream
    // order terminally invalidated - a transient rejection (upstream
    // unreachable, retryable orderNotReady) must leave the challenge proof
    // servable: the validator fetches on its own schedule, and dropping
    // the token would make every later retry permanently unvalidatable
    // (found live, public-mode run 2026-11-20). Only the
    // SUCCESS path (or a terminal invalid, detected by the poll loop's
    // own "invalid" branch) clears the proof.
    let (upstream_order, csr_key_pem) = match state
        .upstream
        .as_ref()
        .expect("upstream relay gated at new-order")
        .finalize(&relay.order, &domain)
        .await
    {
        Ok(t) => t,
        Err(crate::upstream::UpstreamError::Rejected(detail)) => {
            return (StatusCode::BAD_REQUEST, detail).into_response();
        }
        Err(crate::upstream::UpstreamError::Unreachable(detail)) => {
            return (StatusCode::BAD_GATEWAY, detail).into_response()
        }
    };

    // Poll until the upstream validates the http-01 challenge and signs.
    let upstream_order = match state
        .upstream
        .as_ref()
        .expect("upstream relay gated at new-order")
        .poll_order(&upstream_order)
        .await
    {
        Ok(o) => o,
        Err(crate::upstream::UpstreamError::Rejected(detail)) => {
            return (StatusCode::BAD_REQUEST, detail).into_response();
        }
        Err(crate::upstream::UpstreamError::Unreachable(detail)) => {
            return (StatusCode::BAD_GATEWAY, detail).into_response()
        }
    };
    let Some(cert_url) = upstream_order.certificate.clone() else {
        return (
            StatusCode::BAD_GATEWAY,
            "upstream order valid but no certificate URL",
        )
            .into_response();
    };
    let cert_pem = match state
        .upstream
        .as_ref()
        .expect("upstream relay gated at new-order")
        .download_cert(&cert_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            // Order record keeps `certificate` set - a later finalize
            // completes the download (DESIGN §4.2 failure branches).
            return (StatusCode::BAD_GATEWAY, e.to_string()).into_response();
        }
    };
    if let Some(upstream) = state.upstream.as_ref() {
        upstream.forget_token(&relay.token).await;
    }

    // Cache the chain + the CSR's key (upstream certs carry no local key -
    // the CSR key IS the certificate's private key and belongs with it).
    let cert_id = Uuid::new_v4().to_string();
    let cert_dir = state.config.cert_dir(&cert_id);
    std::fs::create_dir_all(&cert_dir).ok();
    std::fs::write(state.config.cert_path(&cert_id), cert_pem.as_bytes()).ok();
    std::fs::write(state.config.cert_key_path(&cert_id), csr_key_pem.as_bytes()).ok();
    if let Err(e) = crate::ca::set_key_perms(&state.config.cert_key_path(&cert_id)) {
        tracing::warn!(error = %e, "acme: relay cert key permissions");
    }

    let meta = serde_json::json!({
        "domain": domain,
        "pq_mode": sentin8::config::pq_mode(),
        "family": crate::ca::Family::Edge.as_str(),
        "issued_at": now_ts(),
        // an upstream leaf's REAL validity, not the local
        // `leaf_cert_days` window. Public CAs are shortening lifetimes; a
        // synthetic expiry would keep an already-dead leaf in the reuse
        // scan past its notAfter, so the fleet would serve it instead of
        // ordering a fresh one.
        "expires_at": crate::ca::pem_not_after(&cert_pem)
            .map(|dt| dt.timestamp().max(0) as u64)
            .unwrap_or_else(|| now_ts() + state.config.leaf_cert_days * 86400),
        "serial": cert_id,
        "revoked": false,
        "source": "upstream",
        // which directory issued it (`upstream:staging` /
        // `upstream:production` / `upstream:custom-{host}`).
        "issuer": issuer_stamp(&state.config, "upstream"),
        // the ordering workload - reuse and download are scoped by it. Its
        // absence here made an upstream leaf undownloadable (the download
        // gates on the record workload) and non-reusable (the reuse scan
        // matches it), so every retry placed a fresh upstream order until
        // the issuance budget locked the host.
        "workload": order.workload,
    });
    std::fs::write(state.config.cert_meta_path(&cert_id), meta.to_string()).ok();

    // Update the local order to valid.
    let updated_order = OrderRecord {
        id: order.id.clone(),
        status: "valid".into(),
        identifiers: order.identifiers.clone(),
        authorizations: order.authorizations.clone(),
        finalize: order.finalize.clone(),
        certificate: Some(format!("{}/acme/cert/{cert_id}", state.issuer)),
        created_at: order.created_at,
        workload: order.workload.clone(),
        family: crate::ca::Family::Edge.as_str().to_string(),
    };
    let order_path = state.config.orders_dir().join(format!("{order_id}.json"));
    let order_with_upstream = serde_json::json!({
        "order": &updated_order,
        "upstream": RelayState {
            order: upstream_order,
            token: relay.token.clone(),
            challenge_url: relay.challenge_url.clone(),
            challenge_type: relay.challenge_type,
        },
        "is_proxy": true,
    });
    std::fs::write(&order_path, order_with_upstream.to_string()).ok();

    emit_event(
        state,
        "sentin8:acme:order:finalized",
        serde_json::to_value(&updated_order).unwrap_or_default(),
    )
    .await;
    Json(updated_order).into_response()
}

/// Serve an http-01 key authorization for the upstream CA's validator
/// (DESIGN §4.3): `GET /.well-known/acme-challenge/{token}`. The proxy's
/// :80 listener forwards here; the bounded map holds only tokens captured
/// for in-flight external orders. Unauthenticated by design (RFC 8555
/// §8.1) - the token itself is the capability.
#[utoipa::path(
    get,
    path = "/.well-known/acme-challenge/{token}",
    params(("token" = String, Path, description = "Challenge token")),
    responses(
        (status = 200, description = "The key authorization (application/jose+json, upstream orders)"),
        (status = 404, description = "Unknown token / local order"),
    ),
    security(),
)]
pub async fn serve_challenge_token(
    State(state): State<Arc<AppState>>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    let Some(upstream) = state.upstream.as_ref() else {
        return (StatusCode::NOT_FOUND, "no such challenge").into_response();
    };
    match upstream.challenge_tokens.read().await.get(&token) {
        Some((_, key_auth)) => (
            StatusCode::OK,
            [("Content-Type", "text/plain".to_string())],
            key_auth.clone(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "no such challenge").into_response(),
    }
}

/// Append an event to the LOCAL `acme.outbox` for the post-commit relay.
/// Acme operations are system-scoped (no tenant context), so the row carries
/// the system env id. Fail-open: an RLS/insert failure logs and drops - the
/// events are advisory (acme DESIGN §6) - but the durable-retry posture
/// comes from the outbox relay (D1, RS §3): rows persist locally and the
/// relay retries with backoff instead of the old direct `bus.inbox` write
/// that silently dropped on Bus unavailability.
async fn emit_event(state: &AppState, event_type: &str, payload: serde_json::Value) {
    let env_id = sentin8::config::SYSTEM_ENV_ID;
    if let Err(e) = sentin8::bus::outbox::insert_outbox_row_pool(
        &state.pool,
        env_id,
        "acme",
        event_type,
        &payload,
    )
    .await
    {
        tracing::warn!(error = ?e, event_type = %event_type, "acme: failed to insert outbox event");
    }
}

// ── Automated leaf renewal (acme DESIGN §10) ────────────────────

/// `POST /v1/internal/schedules/run` - Sentin8:Cron proxy-back target for
/// the daily leaf-cert renewal sweep. Scans the certificates directory
/// for locally-issued (`source = "local"`) certs whose `expires_at` lands
/// within the next 14 days and re-issues each one (new key + full chain
/// via the same `sign_leaf` path as order finalize); the previous cert
/// stays on disk until its natural expiry (overlap).
///
/// Gated on the caller's certificate (or bearer) identity holding
/// `sentin8:acme:schedules:write` (DESIGN.md §5): the cron workload's
/// certificate carries it through the `m2m_grants` declaration, so an
/// anonymous caller can no longer trigger a fleet-wide re-issue.
#[utoipa::path(
    post,
    path = "/v1/internal/schedules/run",
    responses(
        (status = 200, description = "Renewal sweep completed", body = ScheduleRunResponse),
        (status = 401, description = "No verified workload certificate or bearer token"),
        (status = 403, description = "Caller lacks sentin8:acme:schedules:write"),
    ),
    security(),
)]
pub async fn internal_schedules_run(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(_body): Json<serde_json::Value>,
) -> Response {
    let a = match internal_caller(&state, &headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if let Err(resp) = crate::policy::require_policy(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("sentin8:acme:schedules:write"),
    )
    .await
    {
        return resp.into_response();
    }
    let renewed = sweep(&state).await;
    Json(ScheduleRunResponse {
        renewed,
        status: "completed".to_string(),
    })
    .into_response()
}

/// The internal-route caller identity: the TLS-injected workload certificate
/// resolved against the boot-loaded registry map, else a verified bearer.
///
/// Returns `Err(Response)` (401) when neither credential authenticates.
async fn internal_caller(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<sentin8::auth::client::AuthContext, Response> {
    match sentin8::auth::client::resolve_workload_identity(&state.workloads, headers).await {
        Ok(Some(identity)) => Ok(sentin8::auth::client::AuthContext::from_workload(
            identity, None,
        )),
        Ok(None) => sentin8::auth::client::verify_bearer_token(&state.config.auth_client, headers)
            .await
            .map_err(|(status, msg)| (status, msg).into_response()),
        Err((status, msg)) => Err((status, msg).into_response()),
    }
}

/// The leaf-cert renewal sweep (SDD §2.5) - one pass: scan the
/// certificates directory for locally-issued (`source = "local"`) certs
/// whose `expires_at` lands within the next 14 days and re-issue each
/// (new key + full chain via the same `sign_leaf` path as order
/// finalize); the previous cert stays on disk until its natural expiry
/// (overlap). Called by the internal schedule endpoint AND the internal
/// daily timer - acme links no scheduler client (foundational-service
/// rule), so the timer drives the same pass directly.
pub async fn sweep(state: &AppState) -> usize {
    let certs_dir = state.config.data_dir.join("certificates");
    let mut renewed = 0usize;
    if let Ok(entries) = std::fs::read_dir(&certs_dir) {
        for entry in entries.filter_map(|e| e.ok()) {
            let meta_path = entry.path().join("metadata.json");
            let Ok(metadata_str) = std::fs::read_to_string(&meta_path) else {
                continue;
            };
            let Ok(metadata) = serde_json::from_str::<serde_json::Value>(&metadata_str) else {
                continue;
            };
            if metadata
                .get("revoked")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                continue;
            }
            // Only locally-issued TLS leaf certs (the upstream-relayed and
            // client-cert kinds are minted by their owners, not Acme).
            if metadata.get("source").and_then(|v| v.as_str()) != Some("local") {
                continue;
            }
            let Some(expires_at) = metadata.get("expires_at").and_then(|v| v.as_u64()) else {
                continue;
            };
            // T-14d window: renew when fewer than 14 days remain.
            let now = now_ts();
            if expires_at.saturating_sub(now) > 14 * 86400 {
                continue;
            }
            let Some(domain) = metadata
                .get("domain")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
            else {
                continue;
            };
            // A legacy record that predates the workload binding carries no
            // `workload`. Renewing it verbatim would mint ANOTHER
            // unattributable leaf: `GET /acme/cert/{id}` gates on the record
            // workload (an absent field compares as ""), so the renewed leaf
            // could never be downloaded by any workload and reuse could never
            // match it - the exact shape of the 2026-12-28 incident (ACMT-1).
            // Leave it alone: it stays valid until its natural expiry, and the
            // on-demand path re-mints a fresh, bound leaf when a caller needs
            // it. Fail closed, never widen the binding.
            let legacy_without_workload = metadata
                .get("workload")
                .and_then(|v| v.as_str())
                .is_none_or(|w| w.is_empty());
            if legacy_without_workload {
                tracing::warn!(
                    domain = %domain,
                    serial = metadata.get("serial").and_then(|v| v.as_str()).unwrap_or(""),
                    "acme: renewal sweep skips a legacy record with no workload binding \
                     (it cannot be downloaded or reused; the on-demand path re-mints a bound leaf)"
                );
                continue;
            }
            let san_names = vec![domain.clone()];
            // Re-derived at renewal (DESIGN §4.1d): the plane decides the
            // family, so a leaf always renews into the chain its hostnames
            // belong to.
            let family = family_for(state, &domain).await;
            let (cert_pem, key_pem) = match state.family_ca(family).sign_leaf(
                &domain,
                &san_names,
                state.config.leaf_cert_days,
            ) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, domain = %domain, "acme: renewal sign failed");
                    continue;
                }
            };
            let new_id = Uuid::new_v4().to_string();
            let new_dir = state.config.cert_dir(&new_id);
            std::fs::create_dir_all(&new_dir).ok();
            std::fs::write(state.config.cert_path(&new_id), &cert_pem).ok();
            std::fs::write(state.config.cert_key_path(&new_id), &key_pem).ok();
            let meta = serde_json::json!({
                "domain": domain,
                "pq_mode": sentin8::config::pq_mode(),
                "family": family.as_str(),
                "issued_at": now_ts(),
                "expires_at": now_ts() + state.config.leaf_cert_days * 86400,
                "serial": new_id,
                "revoked": false,
                "source": "local",
                // the provenance stamp the reuse scan keys on.
                "issuer": issuer_stamp(&state.config, "local"),
                // The replaced leaf's ordering workload: download and reuse
                // are scoped by it, so a renewal carries it forward. The guard
                // above skips a legacy record with no workload (it never reaches
                // here); the fallback keeps the write total.
                "workload": metadata.get("workload").cloned().unwrap_or(serde_json::Value::Null),
                "renewed_from": metadata.get("serial").cloned().unwrap_or(serde_json::Value::Null),
            });
            std::fs::write(state.config.cert_meta_path(&new_id), meta.to_string()).ok();
            // Mark the replaced cert revoked so the inventory shows the handover.
            if let Some(old_serial) = metadata.get("serial").and_then(|v| v.as_str()) {
                mark_revoked(&state.config.cert_dir(old_serial), now);
            }
            emit_event(
                state,
                "sentin8:acme:certificate:renewed",
                serde_json::json!({
                    "domain": domain, "old_cert_id": metadata.get("serial"),
                    "new_cert_id": new_id,
                }),
            )
            .await;
            renewed += 1;
        }
    }
    tracing::info!(renewed, "acme: leaf renewal sweep");
    renewed
}

/// Flip `revoked` on an existing certificate's metadata.json (best-effort -
/// a failed mark is logged and the sweep continues).
fn mark_revoked(cert_dir: &std::path::Path, now: u64) {
    let meta_path = cert_dir.join("metadata.json");
    let Ok(s) = std::fs::read_to_string(&meta_path) else {
        return;
    };
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&s) else {
        return;
    };
    v["revoked"] = serde_json::Value::Bool(true);
    v["revoked_at"] = serde_json::Value::Number(now.into());
    if let Err(e) = std::fs::write(&meta_path, v.to_string()) {
        tracing::warn!(error = %e, path = %meta_path.display(), "acme: failed to mark replaced cert revoked");
    }
}

/// The RFC 8555 directory (resource URLs built from the request Host).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcmeDirectory {
    /// The newNonce resource URL.
    pub new_nonce: String,
    /// The newOrder resource URL.
    pub new_order: String,
    /// The keyChange resource URL.
    pub key_change: String,
}

/// The `POST /v1/internal/schedules/run` reply (cron proxy-back).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ScheduleRunResponse {
    /// The number of leaf certs checked in the sweep.
    pub renewed: usize,
    /// Always `completed`.
    pub status: String,
}
