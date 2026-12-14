//! Network address policy for explicit opt-in online revocation retrieval.
//!
//! Online verification requests are confined to http(s) URLs discovered in
//! certificate extensions. Every URL is parsed by a strict ASCII-only parser
//! that rejects the confusion primitives used in SSRF bypasses (userinfo,
//! backslashes, numeric host smuggling). Every resolved address must pass the
//! special-use registry rejection before a connection; IPv4-mapped IPv6
//! addresses are normalized before classification so `::ffff:127.0.0.1`
//! cannot smuggle a loopback past the policy. Redirect targets repeat the
//! full validate-resolve-classify chain.

/// A strictly parsed http(s) endpoint. No userinfo, no fragment, ASCII host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Reason an endpoint or address fails network policy; stable for reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyRejection {
    UnsupportedScheme,
    MalformedUrl,
    UserinfoPresent,
    InvalidHost,
    InvalidPort,
    SpecialUseAddress,
}

/// Parse an http(s) URL under the strict endpoint grammar.
pub fn parse_endpoint(url: &str) -> Result<Endpoint, PolicyRejection> {
    if url.len() > 2048 || !url.is_ascii() || url.bytes().any(|b| b < 0x21 || b == b'\\') {
        return Err(PolicyRejection::MalformedUrl);
    }
    let (tls, rest) = if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else {
        return Err(PolicyRejection::UnsupportedScheme);
    };
    if rest.contains('@') {
        return Err(PolicyRejection::UserinfoPresent);
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    if authority.is_empty() || path.contains(['?', '#']) {
        return Err(PolicyRejection::MalformedUrl);
    }
    let (host, port) = parse_authority(authority, tls)?;
    Ok(Endpoint {
        tls,
        host,
        port,
        path: path.to_string(),
    })
}

fn parse_authority(authority: &str, tls: bool) -> Result<(String, u16), PolicyRejection> {
    let default = if tls { 443 } else { 80 };
    if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed.find(']').ok_or(PolicyRejection::MalformedUrl)?;
        let host = &bracketed[..end];
        let port = match bracketed[end + 1..].strip_prefix(':') {
            Some(digits) => parse_port(digits)?,
            None if end + 1 == bracketed.len() => default,
            _ => return Err(PolicyRejection::MalformedUrl),
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(PolicyRejection::InvalidHost);
        }
        return Ok((host.to_ascii_lowercase(), port));
    }
    if authority.contains(['[', ']']) {
        return Err(PolicyRejection::MalformedUrl);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, digits))
            if digits.bytes().all(|b| b.is_ascii_digit()) && !digits.is_empty() =>
        {
            (host, parse_port(digits)?)
        }
        Some(_) => return Err(PolicyRejection::InvalidPort),
        None => (authority, default),
    };
    if !valid_host_name(host) {
        return Err(PolicyRejection::InvalidHost);
    }
    Ok((host.trim_end_matches('.').to_ascii_lowercase(), port))
}

fn parse_port(digits: &str) -> Result<u16, PolicyRejection> {
    if digits.len() > 5 {
        return Err(PolicyRejection::InvalidPort);
    }
    let port: u32 = digits.parse().map_err(|_| PolicyRejection::InvalidPort)?;
    if port == 0 || port > 65535 {
        return Err(PolicyRejection::InvalidPort);
    }
    Ok(port as u16)
}

/// Hostnames confine to ASCII alphanumeric/hyphen/dot labels. Numeric forms
/// beyond strict dotted-quad IPv4 are rejected: decimal, octal or hex integer
/// hosts are classic SSRF smuggling forms and revocation endpoints never use
/// them legitimately.
fn valid_host_name(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    if trimmed
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
    {
        return false;
    }
    if trimmed.split('.').any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return false;
    }
    if trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // Numeric smuggling forms: decimal, octal or hex integer hosts in one to
    // four parts (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`) resolve
    // to IPv4 in OS resolvers but fail strict parsing. They never legitimately
    // name revocation endpoints, so reject rather than rely on connect-time
    // classification alone. Alphabetic labels such as `1e100.net` pass.
    let numericish = |label: &str| {
        label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .or_else(|| label.strip_prefix("0X"))
                .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    if trimmed.split('.').all(numericish) {
        return false;
    }
    true
}

/// IPv4 special-use rejection table as (network, prefix length) pairs,
/// covering RFC 6890/8190 ranges plus the cloud metadata endpoint through
/// the link-local block.
const IPV4_SPECIAL_USE: &[(u32, u8)] = &[
    (0x00000000, 8),  // 0.0.0.0/8 this-network
    (0x0A000000, 8),  // 10.0.0.0/8 private
    (0x64400000, 10), // 100.64.0.0/10 shared carrier NAT
    (0x7F000000, 8),  // 127.0.0.0/8 loopback
    (0xA9FE0000, 16), // 169.254.0.0/16 link-local incl. metadata 169.254.169.254
    (0xAC100000, 12), // 172.16.0.0/12 private
    (0xC0000000, 24), // 192.0.0.0/24 protocol assignments
    (0xC0000200, 24), // 192.0.2.0/24 TEST-NET-1
    (0xC0586300, 24), // 192.88.99.0/24 deprecated 6to4 relay
    (0xC0A80000, 16), // 192.168.0.0/16 private
    (0xC6120000, 15), // 198.18.0.0/15 benchmarking
    (0xC6336400, 24), // 198.51.100.0/24 TEST-NET-2
    (0xCB007100, 24), // 203.0.113.0/24 TEST-NET-3
    (0xE0000000, 4),  // 224.0.0.0/4 multicast
    (0xF0000000, 4),  // 240.0.0.0/4 reserved incl. broadcast 255.255.255.255
];

fn in_range(value: u32, network: u32, prefix: u8) -> bool {
    (value ^ network).leading_zeros() >= prefix as u32
}

pub fn ipv4_publicly_routable(ip: std::net::Ipv4Addr) -> bool {
    let value = u32::from_be_bytes(ip.octets());
    !IPV4_SPECIAL_USE
        .iter()
        .any(|&(network, prefix)| in_range(value, network, prefix))
}

/// IPv6 classification: v4-mapped, v4-compatible and NAT64 forms normalize to
/// the embedded IPv4 before classification; documentation, unique-local,
/// link-local, multicast, unspecified and discard ranges are rejected.
pub fn ipv6_publicly_routable(ip: std::net::Ipv6Addr) -> bool {
    if let Some(v4) = ip
        .to_ipv4_mapped()
        .or_else(|| ipv4_compatible(ip))
        .or_else(|| nat64_embedded(ip))
    {
        return ipv4_publicly_routable(v4);
    }
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let seg = ip.segments();
    if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 {
        return false; // fc00::/7 unique local; fe80::/10 link-local
    }
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false; // 2001:db8::/32 documentation
    }
    if (seg[0] == 0x2001 && seg[1] == 0x0002) || (seg[0] == 0x3fff && seg[1] < 0x1000) {
        return false; // benchmarking 2001:2::/48; documentation 3fff::/20
    }
    if seg[0] == 0x2002 || (seg[0] == 0x2001 && seg[1] == 0) {
        return false; // 6to4/Teredo transition space embeds IPv4 opaquely
    }
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        return false; // residual NAT64 local-use forms beyond the /96 above
    }
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return false; // 100::/64 discard-only
    }
    if ip.segments()[..7].iter().all(|&s| s == 0) {
        return false; // residual low-space forms such as ::/96 non-public remainder
    }
    true
}

fn ipv4_compatible(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let octets = ip.octets();
    if octets[..12].iter().all(|&b| b == 0)
        && u32::from_be_bytes(octets[12..16].try_into().unwrap()) > 1
    {
        Some(std::net::Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ))
    } else {
        None
    }
}

fn nat64_embedded(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let octets = ip.octets();
    if octets[0] == 0x00
        && octets[1] == 0x64
        && octets[2] == 0xff
        && octets[3] == 0x9b
        && octets[4..12].iter().all(|&b| b == 0)
    {
        Some(std::net::Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ))
    } else {
        None
    }
}

/// Classify an address for the connect-time policy: true when the address may
/// be contacted under the default-deny special-use policy.
pub fn address_permitted(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => ipv4_publicly_routable(v4),
        std::net::IpAddr::V6(v6) => ipv6_publicly_routable(v6),
    }
}
