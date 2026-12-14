//! V09 evidence: online retrieval rejects redirects to loopback/private
//! addresses, oversized responses and slow responses. The harness runs a
//! loopback listener explicitly permitted only at its exact socket address;
//! everything else must pass the production registry classification, so the
//! tests exercise the same enforcement path production uses.

use signet::netfetch::{FetchLimits, fetch_http};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

struct Harness {
    address: SocketAddr,
    join: std::thread::JoinHandle<()>,
}

/// Start a one-shot loopback responder. `respond` receives the accepted
/// stream after the request bytes are drained.
fn serve(respond: impl FnOnce(TcpStream) + Send + 'static) -> Harness {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let join = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buffer = [0u8; 4096];
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            // Drain the request head; content is irrelevant to behavior.
            let _ = stream.read(&mut buffer);
            respond(stream);
        }
    });
    Harness { address, join }
}

fn permit_only(address: SocketAddr) -> impl Fn(&SocketAddr) -> bool {
    move |candidate| *candidate == address
}

fn limits() -> FetchLimits {
    FetchLimits {
        max_bytes: 4096,
        max_redirects: 3,
        connect_timeout: Duration::from_millis(500),
        total_timeout: Duration::from_millis(1500),
    }
}

fn url(address: SocketAddr, path: &str) -> String {
    format!("http://{address}{path}")
}

#[test]
fn happy_path_retrieves_signed_object_bytes() {
    let harness = serve(|mut stream| {
        let body = b"CRLBYTES";
        let response = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.write_all(body);
    });
    let permit = permit_only(harness.address);
    let result = fetch_http(&url(harness.address, "/ca.crl"), &permit, &limits());
    harness.join.join().unwrap();
    assert_eq!(result.as_deref(), Ok(&b"CRLBYTES"[..]));
}

#[test]
fn production_default_policy_rejects_loopback_entirely() {
    let harness = serve(|_| panic!("must never be connected"));
    // Deny-all hook mirrors production: no harness exception exists, so the
    // loopback listener itself is unreachable under the registry policy.
    let deny_all = |_: &SocketAddr| false;
    let result = fetch_http(&url(harness.address, "/ca.crl"), &deny_all, &limits());
    assert_eq!(result, Err("address-not-permitted"));
    drop(harness);
}

#[test]
fn redirect_to_unlisted_loopback_port_is_rejected() {
    // The harness listener redirects to a *different* loopback port: outside
    // the pinned exception, so the hop must fail policy even though both
    // endpoints are loopback.
    let harness = serve(|mut stream| {
        let _ =
            stream.write_all(b"HTTP/1.0 302 Found\r\nLocation: http://127.0.0.1:9/evil\r\n\r\n");
    });
    let permit = permit_only(harness.address);
    let result = fetch_http(&url(harness.address, "/ca.crl"), &permit, &limits());
    harness.join.join().unwrap();
    assert_eq!(result, Err("address-not-permitted"));
}

#[test]
fn redirect_to_private_metadata_address_is_rejected() {
    let harness = serve(|mut stream| {
        let _ = stream.write_all(
            b"HTTP/1.0 301 Moved\r\nLocation: http://169.254.169.254/latest/meta-data\r\n\r\n",
        );
    });
    let permit = permit_only(harness.address);
    let result = fetch_http(&url(harness.address, "/ca.crl"), &permit, &limits());
    harness.join.join().unwrap();
    assert_eq!(result, Err("address-not-permitted"));
}

#[test]
fn redirect_to_nonhttp_scheme_is_rejected() {
    let harness = serve(|mut stream| {
        let _ = stream.write_all(b"HTTP/1.0 302 Found\r\nLocation: file:///etc/passwd\r\n\r\n");
    });
    let permit = permit_only(harness.address);
    let result = fetch_http(&url(harness.address, "/ca.crl"), &permit, &limits());
    harness.join.join().unwrap();
    assert_eq!(result, Err("redirect-rejected-by-policy"));
}

#[test]
fn redirect_loop_is_bounded() {
    // The listener redirects to itself; the redirect cap must terminate the
    // chain. Sequential connections each get one response.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let join = std::thread::spawn(move || {
        for _ in 0..8 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.read(&mut buffer);
                let location =
                    format!("HTTP/1.0 302 Found\r\nLocation: http://{address}/loop\r\n\r\n");
                let _ = stream.write_all(location.as_bytes());
            }
        }
    });
    let permit = permit_only(address);
    let result = fetch_http(&url(address, "/ca.crl"), &permit, &limits());
    assert_eq!(result, Err("too-many-redirects"));
    drop(join);
}

#[test]
fn oversized_response_is_rejected() {
    let harness = serve(|mut stream| {
        let body = vec![b'x'; 8192];
        let response = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.write_all(&body);
    });
    let permit = permit_only(harness.address);
    let result = fetch_http(&url(harness.address, "/big.crl"), &permit, &limits());
    harness.join.join().unwrap();
    assert_eq!(result, Err("response-too-large"));
}

#[test]
fn slow_response_times_out() {
    let harness = serve(|stream| {
        // Never respond; hold the connection open past the total timeout.
        std::thread::sleep(Duration::from_secs(4));
        drop(stream);
    });
    let permit = permit_only(harness.address);
    let started = std::time::Instant::now();
    let result = fetch_http(&url(harness.address, "/slow.crl"), &permit, &limits());
    let elapsed = started.elapsed();
    assert!(
        matches!(result, Err("total-timeout") | Err("read-failed-or-timeout")),
        "{result:?}"
    );
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
    drop(harness);
}

#[test]
fn https_endpoints_are_not_retrieved_in_this_slice() {
    let deny_all = |_: &SocketAddr| false;
    let result = fetch_http("https://ocsp.example.com/", &deny_all, &limits());
    assert_eq!(result, Err("https-unsupported"));
}
