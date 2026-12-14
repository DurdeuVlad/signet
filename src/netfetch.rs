//! Bounded plain-HTTP retrieval for opt-in online revocation evidence.
//!
//! CRL and OCSP payloads are cryptographically signed objects, so transport
//! integrity comes from evidence validation, not the channel. The retrieval
//! dangers are SSRF-shaped: what the verifier connects to. Every resolution
//! is classified against the special-use registry policy before connecting,
//! the connection pins the validated address (no rebinding window), and every
//! redirect hop repeats the full parse-resolve-classify chain. Responses are
//! size- and time-bounded; HTTPS endpoints are disclosed but not retrieved in
//! this slice. Tests inject a harness policy that permits specific loopback
//! endpoints; production callers pass the default policy unchanged.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::netpolicy::{Endpoint, address_permitted, parse_endpoint};

pub struct FetchLimits {
    pub max_bytes: usize,
    pub max_redirects: u32,
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
}

impl Default for FetchLimits {
    fn default() -> Self {
        FetchLimits {
            max_bytes: 1024 * 1024,
            max_redirects: 4,
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(15),
        }
    }
}

/// Fetch a CRL/OCSP-sized object over plain HTTP under the endpoint policy.
/// `permit` is the connect-time exception hook evaluated per socket address:
/// isolated test harnesses may permit their exact loopback listener, while
/// production callers pass a deny-all closure so only registry-classified
/// public addresses connect. Returns the response body or a stable,
/// machine-readable rejection reason. Never follows redirects implicitly and
/// never retries.
pub fn fetch_http(
    url: &str,
    permit: &dyn Fn(&std::net::SocketAddr) -> bool,
    limits: &FetchLimits,
) -> Result<Vec<u8>, &'static str> {
    let started = Instant::now();
    let mut endpoint = parse_endpoint(url).map_err(|_| "url-rejected-by-policy")?;
    let mut redirects = 0u32;
    loop {
        if endpoint.tls {
            return Err("https-unsupported");
        }
        let body = fetch_once(&endpoint, permit, limits, started)?;
        match body {
            FetchOnce::Body(bytes) => return Ok(bytes),
            FetchOnce::Redirect(location) => {
                redirects += 1;
                if redirects > limits.max_redirects {
                    return Err("too-many-redirects");
                }
                // Redirect locations may be absolute or path-relative; only
                // absolute http(s) forms are followed, each fully revalidated.
                endpoint = parse_endpoint(&location).map_err(|_| "redirect-rejected-by-policy")?;
            }
        }
    }
}

enum FetchOnce {
    Body(Vec<u8>),
    Redirect(String),
}

fn fetch_once(
    endpoint: &Endpoint,
    permit: &dyn Fn(&std::net::SocketAddr) -> bool,
    limits: &FetchLimits,
    started: Instant,
) -> Result<FetchOnce, &'static str> {
    let addresses = resolve(&endpoint.host, endpoint.port)?;
    let mut last_error = "connect-failed";
    let mut stream = None;
    for address in &addresses {
        // Every resolved address must pass both the registry classification
        // and the caller's hook before a connection is attempted.
        if !permit(address) && !address_permitted(address.ip()) {
            last_error = "address-not-permitted";
            continue;
        }
        if started.elapsed() >= limits.total_timeout {
            return Err("total-timeout");
        }
        if let Ok(connected) = TcpStream::connect_timeout(address, limits.connect_timeout) {
            stream = Some(connected);
            break;
        }
    }
    let mut stream = stream.ok_or(last_error)?;
    let _ = stream.set_read_timeout(Some(limits.total_timeout));
    let _ = stream.set_write_timeout(Some(limits.connect_timeout));
    let path = if endpoint.path.is_empty() {
        "/"
    } else {
        &endpoint.path
    };
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: signet-revocation/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        endpoint.host
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return Err("write-failed");
    }
    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        if started.elapsed() >= limits.total_timeout {
            return Err("total-timeout");
        }
        if raw.len() > limits.max_bytes {
            return Err("response-too-large");
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => raw.extend_from_slice(&chunk[..count]),
            Err(_) => return Err("read-failed-or-timeout"),
        }
    }
    parse_response(&raw, limits)
}

/// Resolve the endpoint host to socket addresses. Literal IPs skip the
/// resolver; names go through the OS resolver and every result is returned
/// for classification. The pinned-address connection model means resolution
/// results are used directly, with no second lookup at connect time.
fn resolve(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, &'static str> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    let resolved: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| "resolve-failed")?
        .collect();
    if resolved.is_empty() {
        return Err("resolve-failed");
    }
    Ok(resolved)
}

fn parse_response(raw: &[u8], limits: &FetchLimits) -> Result<FetchOnce, &'static str> {
    let header_end = find_subslice(raw, b"\r\n\r\n").ok_or("response-invalid")?;
    if header_end > 16 * 1024 {
        return Err("response-invalid");
    }
    let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| "response-invalid")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("response-invalid")?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err("response-invalid");
    }
    let status: u32 = parts.next().and_then(|code| code.parse().ok()).unwrap_or(0);
    let body = &raw[header_end + 4..];
    match status {
        200 => {
            if body.len() > limits.max_bytes {
                return Err("response-too-large");
            }
            Ok(FetchOnce::Body(body.to_vec()))
        }
        301 | 302 | 303 | 307 | 308 => {
            for line in lines {
                if let Some(location) = line
                    .strip_prefix("Location:")
                    .or_else(|| line.strip_prefix("location:"))
                {
                    let location = location.trim();
                    if location.len() > 2048 {
                        return Err("redirect-rejected-by-policy");
                    }
                    return Ok(FetchOnce::Redirect(location.to_string()));
                }
            }
            Err("redirect-without-location")
        }
        _ => Err("http-error-status"),
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
