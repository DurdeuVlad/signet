//! Bounded opt-in network diagnostics (slice 13.03): only explicitly
//! selected, disclosed endpoints are contacted — ever. Connectivity is
//! reported as connectivity ONLY: a successful TCP connect or HTTP 200
//! is never trust, never valid evidence, never revocation health. Every
//! result is independent; offline mode is a guaranteed zero-network mode
//! by construction, not by discipline.

use serde::Serialize;

/// One explicitly selected network check. The endpoint disclosure is
/// part of the check itself — a check without its disclosure cannot be
/// constructed.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct NetworkCheck {
    pub id: String,
    /// Exact endpoint URL the check contacts — disclosed to the caller
    /// before execution, always.
    pub endpoint: String,
    /// What the check sends — honest declaration. Diagnostic reads send
    /// no document, no identity material, nothing beyond the bare GET.
    pub data_sent: String,
}

#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectivityVerdict {
    /// TCP+HTTP exchange completed — connectivity ONLY. Not trust, not
    /// evidence validity, not revocation health.
    ConnectivityOk,
    /// The endpoint could not be reached or the exchange failed.
    ConnectivityFailed,
    /// The endpoint was rejected by address/URL policy before any
    /// connection attempt — never contacted at all.
    PolicyRejected,
    /// Response exceeded bounds or time — reported distinctly from
    /// hard failure because the endpoint may be reachable yet abusive.
    BoundsViolated,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct NetworkCheckResult {
    pub id: String,
    pub endpoint_contacted: String,
    pub verdict: ConnectivityVerdict,
    /// Bytes received — bounded by the fetch limits.
    pub bytes_received: u64,
    /// Explicit separation reminder baked into every result: this says
    /// nothing about trust or evidence validity.
    pub trust_established: bool,
    pub evidence_validated: bool,
}

/// Execute explicitly selected network checks through the shared bounded
/// fetch machinery. Offline mode cannot reach this function at all —
/// callers structure that by construction; the function itself still
/// only ever contacts what it is given, each endpoint independent.
pub fn run_network_checks(
    checks: &[NetworkCheck],
    permit: &dyn Fn(&std::net::SocketAddr) -> bool,
) -> Vec<NetworkCheckResult> {
    checks
        .iter()
        .map(|check| {
            let limits = crate::netfetch::FetchLimits {
                max_bytes: 256 * 1024,
                max_redirects: 2,
                connect_timeout: std::time::Duration::from_secs(5),
                total_timeout: std::time::Duration::from_secs(10),
            };
            let (verdict, bytes_received) =
                match crate::netfetch::fetch_http(&check.endpoint, permit, &limits) {
                    Ok(bytes) => (ConnectivityVerdict::ConnectivityOk, bytes.len() as u64),
                    Err(reason) => {
                        let verdict = if reason.contains("policy") || reason.contains("https") {
                            ConnectivityVerdict::PolicyRejected
                        } else if reason.contains("bytes") || reason.contains("timeout") {
                            ConnectivityVerdict::BoundsViolated
                        } else {
                            ConnectivityVerdict::ConnectivityFailed
                        };
                        (verdict, 0)
                    }
                };
            NetworkCheckResult {
                id: check.id.clone(),
                endpoint_contacted: check.endpoint.clone(),
                verdict,
                bytes_received,
                trust_established: false,
                evidence_validated: false,
            }
        })
        .collect()
}
