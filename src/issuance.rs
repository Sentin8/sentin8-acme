// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Acme
// SPDX-License-Identifier: Apache-2.0

//! Certificate issuance identity and entitlement (design §3.1).
//!
//! Local issuance is a certificate-authenticated internal protocol. The
//! caller's identity is its workload client certificate (`CN=m2m-{workload}`)
//! - the same identity every other platform call uses. This module answers
//! the two questions the issuance routes ask:
//!
//! 1. *Who is calling?* - [`caller_workload`] reads the TLS-injected
//!    `X-Sentin8-Client-Cert-Subject` header set by the service's own TLS
//!    layer after verifying the certificate against the platform CA.
//! 2. *May that caller request that hostname?* - [`entitled`] holds when the
//!    workload owns the hostname it names.
//!
//! Nothing here is configurable: the entitlement rule derives from the host
//! mapping and the workload naming convention.

use std::sync::Arc;

use sentin8::tls::contracts::Mapping;

use crate::state::AppState;

/// The header the TLS layer injects with the verified client certificate's
/// subject CN (`m2m-{workload}`).
const HEADER_CLIENT_CERT_SUBJECT: &str = "x-sentin8-client-cert-subject";

/// The ingress bridge identity - the proxy terminates TLS for every hostname
/// it fronts.
const INGRESS_BRIDGE_WORKLOAD: &str = "sentin8-proxy-tls";

/// The caller's workload name, read from the TLS-injected client-certificate
/// subject header.
///
/// Returns `None` when no certificate was presented (the TLS layer sets the
/// header only for a CA-verified `CN=m2m-{workload}` leaf), so the caller
/// answers `401`.
pub fn caller_workload(headers: &axum::http::HeaderMap) -> Option<String> {
    let subject = headers
        .get(HEADER_CLIENT_CERT_SUBJECT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let workload = subject.strip_prefix("m2m-")?.trim();
    (!workload.is_empty()).then(|| workload.to_string())
}

/// Whether `workload` is a `{service}-tls` identity (the certificate-side
/// identity every service's TLS layer carries).
///
/// The `{service}` half may be either the colon identity (`sentin8:auth`)
/// or its dash form (`sentin8-auth`) - both spellings occur in the workload
/// registry, and the entitlement rule normalises them.
pub fn is_tls_workload(workload: &str) -> bool {
    workload.ends_with("-tls") && workload.len() > "-tls".len()
}

/// The service half of a `{service}-tls` workload, normalised to the dash
/// form (`sentin8-auth`). `None` when the workload is not a `-tls` identity.
pub fn tls_service_dash(workload: &str) -> Option<String> {
    workload
        .strip_suffix("-tls")
        .filter(|s| !s.is_empty())
        .map(sentin8::config::service_dash_form)
}

/// Whether `workload` is entitled to a certificate for `hostname`
/// (design §3.1 rule 2).
///
/// One of:
///
/// - the hostname resolves to a mapping whose service, in dash form, is `D`
///   and the workload is `{D}-tls`;
/// - the workload is the ingress bridge identity and the hostname is
///   fleet-owned - the bridge terminates TLS for every hostname it fronts;
/// - the hostname is a built-in local form and the caller is any
///   authenticated `-tls` workload.
///
/// The resolution answer is the one the issuance route already obtained from
/// [`AppState::hosts`] (static platform mapping, then the Sys owner API).
pub async fn entitled(
    state: &AppState,
    workload: &str,
    hostname: &str,
    resolved: Option<&Arc<Mapping>>,
) -> bool {
    // Built-in local forms: any authenticated `-tls` workload may hold a leaf
    // for them (loopback, `.localhost`, `.local`, RFC 1918 literals).
    if sentin8::config::is_builtin_local(hostname) {
        return is_tls_workload(workload);
    }
    // The ingress bridge terminates TLS for every hostname it fronts.
    if workload == INGRESS_BRIDGE_WORKLOAD
        && (sentin8::config::is_fleet_hostname(hostname, &state.config.sentin8_domain)
            || resolved.is_some())
    {
        return true;
    }
    // The hostname's owning service, in dash form (`auth` -> `sentin8-auth`).
    let Some(mapping) = resolved else {
        return false;
    };
    let Some(owner_dash) = mapping_service_dash(&mapping.service) else {
        return false;
    };
    tls_service_dash(workload).as_deref() == Some(owner_dash.as_str())
}

/// The dash form of a mapping's `service` field.
///
/// The field carries the full identity (`sentin8:auth`) for an enrolled
/// service (the platform-plane static mapping and the Sys owner answer both
/// publish `service_type`). A bare leaf label is the platform default
/// (`{label}` -> `sentin8:{label}`). Both normalise to the dash identity
/// (`sentin8-auth`).
fn mapping_service_dash(service: &str) -> Option<String> {
    let trimmed = service.trim();
    if trimmed.is_empty() {
        return None;
    }
    let canonical = if trimmed.contains(':') {
        sentin8::config::canonical_service_type(trimmed)
    } else {
        // A bare leaf label names a platform service (the platform plane's
        // subdomain label IS the service leaf); a hyphen form is legacy.
        sentin8::config::canonical_service_type(&format!("sentin8-{trimmed}"))
    };
    Some(sentin8::config::service_dash_form(&canonical))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workload_comes_from_the_injected_subject_header() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            HEADER_CLIENT_CERT_SUBJECT,
            "m2m-sentin8-auth-tls".parse().unwrap(),
        );
        assert_eq!(caller_workload(&headers).as_deref(), Some("sentin8-auth-tls"));
    }

    #[test]
    fn a_missing_or_foreign_certificate_subject_is_no_caller() {
        assert_eq!(caller_workload(&axum::http::HeaderMap::new()), None);
        let mut headers = axum::http::HeaderMap::new();
        // A CN that is not a platform workload identity is refused.
        headers.insert(HEADER_CLIENT_CERT_SUBJECT, "CN=evil".parse().unwrap());
        assert_eq!(caller_workload(&headers), None);
        headers.insert(HEADER_CLIENT_CERT_SUBJECT, "m2m-".parse().unwrap());
        assert_eq!(caller_workload(&headers), None);
    }

    #[test]
    fn tls_workloads_and_their_services() {
        assert!(is_tls_workload("sentin8-auth-tls"));
        assert!(!is_tls_workload("sentin8-auth"));
        assert!(!is_tls_workload("-tls"));
        assert_eq!(
            tls_service_dash("sentin8-auth-tls").as_deref(),
            Some("sentin8-auth")
        );
        assert_eq!(tls_service_dash("auth-tls").as_deref(), Some("auth"));
        assert_eq!(tls_service_dash("sentin8-auth"), None);
    }

    #[test]
    fn mapping_service_normalises_to_the_dash_identity() {
        assert_eq!(mapping_service_dash("auth").as_deref(), Some("sentin8-auth"));
        assert_eq!(
            mapping_service_dash("sentin8:auth").as_deref(),
            Some("sentin8-auth")
        );
        assert_eq!(mapping_service_dash("").as_deref(), None);
    }
}
