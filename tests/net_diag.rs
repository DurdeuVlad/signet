//! Acceptance evidence for bounded network diagnostics (slice 13.03):
//! only explicitly selected disclosed endpoints are contacted; results
//! are independent; connectivity is never trust. Real loopback-server
//! evidence — the permit injection is the test harness documented in
//! netfetch, never a production relaxation.

#![cfg(windows)]

use signet::net_diag::{ConnectivityVerdict, NetworkCheck, run_network_checks};

fn check(id: &str, endpoint: &str) -> NetworkCheck {
    NetworkCheck {
        id: id.into(),
        endpoint: endpoint.into(),
        data_sent: "none — bare GET, no document or identity data".into(),
    }
}

/// Harness server: minimal HTTP responder on loopback in a thread —
/// no external dependencies, fully synthetic.
struct HarnessServer {
    port: u16,
    shutdown: std::sync::mpsc::Sender<()>,
}

fn start_server(body: &'static [u8]) -> HarnessServer {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("binds loopback");
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        loop {
            if rx.try_recv().is_ok() {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buffer = [0u8; 4096];
                    let _ = stream.read(&mut buffer);
                    let mut response = format!(
                        "HTTP/1.1 200 OK{0}{1}Content-Length: {2}{0}{1}Connection: close{0}{1}{0}{1}",
                        char::from(13u8),
                        char::from(10u8),
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.write_all(body);
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
    });
    HarnessServer { port, shutdown: tx }
}

impl Drop for HarnessServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(());
    }
}

fn permit_loopback(addr: &std::net::SocketAddr) -> bool {
    addr.ip().is_loopback()
}

fn permit_nothing(_addr: &std::net::SocketAddr) -> bool {
    false
}

/// Connectivity evidence: a reachable explicitly-selected endpoint
/// reports ConnectivityOk with byte counts — and trust fields are
/// structurally false even on success.
#[test]
fn reachable_endpoint_reports_connectivity_not_trust() {
    let server = start_server(b"diagnostic probe response body");
    let endpoint = format!("http://127.0.0.1:{}/probe", server.port);
    let results = run_network_checks(&[check("probe", &endpoint)], &permit_loopback);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].verdict, ConnectivityVerdict::ConnectivityOk);
    assert!(results[0].bytes_received > 0, "bytes counted");
    assert!(!results[0].trust_established, "connectivity is never trust");
    assert!(
        !results[0].evidence_validated,
        "connectivity is never evidence validity"
    );
    assert_eq!(
        results[0].endpoint_contacted, endpoint,
        "contact disclosure exact"
    );
}

/// Policy rejection: a non-permitted endpoint is never contacted —
/// the rejection happens before any connection.
#[test]
fn non_permitted_endpoints_are_never_contacted() {
    let server = start_server(b"should never be read");
    let endpoint = format!("http://127.0.0.1:{}/probe", server.port);
    let results = run_network_checks(&[check("blocked", &endpoint)], &permit_nothing);
    assert!(
        matches!(
            results[0].verdict,
            ConnectivityVerdict::PolicyRejected | ConnectivityVerdict::ConnectivityFailed
        ),
        "rejected before contact: {:?}",
        results[0].verdict
    );
    assert_eq!(results[0].bytes_received, 0, "nothing transferred");
}

/// Independence: one failing check never drags down a succeeding one —
/// results are per-endpoint facts.
#[test]
fn results_are_independent_per_endpoint() {
    let server = start_server(b"independence proof");
    let good = format!("http://127.0.0.1:{}/ok", server.port);
    // A port nothing listens on.
    let bad = "http://127.0.0.1:1/unreachable".to_string();
    let results = run_network_checks(
        &[check("good", &good), check("bad", &bad)],
        &permit_loopback,
    );
    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0].verdict,
        ConnectivityVerdict::ConnectivityOk,
        "good succeeds"
    );
    assert_ne!(
        results[1].verdict,
        ConnectivityVerdict::ConnectivityOk,
        "bad fails independently"
    );
    assert_eq!(results[1].bytes_received, 0);
}

/// HTTPS endpoints are disclosed but not retrieved — policy-rejected,
/// never silently downgraded to plain HTTP.
#[test]
fn https_is_disclosed_not_retrieved() {
    let results = run_network_checks(
        &[check("secure", "https://example.test/never-contacted")],
        &permit_loopback,
    );
    assert_eq!(
        results[0].verdict,
        ConnectivityVerdict::PolicyRejected,
        "https rejects as unsupported, never downgrades"
    );
    assert_eq!(results[0].bytes_received, 0);
}

/// Oversized responses hit the byte bound — distinct verdict, not
/// silent truncation to a fake success.
#[test]
fn oversized_responses_hit_bounds() {
    let big = vec![b'x'; 512 * 1024];
    let leaked: &'static [u8] = Box::leak(big.into_boxed_slice());
    let server = start_server(leaked);
    let endpoint = format!("http://127.0.0.1:{}/big", server.port);
    let results = run_network_checks(&[check("big", &endpoint)], &permit_loopback);
    assert!(
        matches!(
            results[0].verdict,
            ConnectivityVerdict::BoundsViolated | ConnectivityVerdict::ConnectivityFailed
        ),
        "oversized never reports clean success: {:?}",
        results[0].verdict
    );
}
