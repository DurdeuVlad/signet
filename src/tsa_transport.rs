//! HTTPS transport for RFC 3161 timestamp queries through WinHTTP.
//! Network use is never implicit: this module is only invoked by an
//! authorized execute path with a plan-bound endpoint. Timeouts are
//! bounded so a hung TSA can never hang the ceremony; failure is
//! surfaced honestly and never retried — an uncertain post-call
//! outcome must not duplicate submissions.

#![cfg(windows)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    /// The endpoint is not a parseable https URL — refuses before any
    /// network object is created. Plaintext http is rejected here as
    /// well: the transport layer defends the policy even if a caller
    /// forgets to.
    UnparseableEndpoint,
    /// Session, connection or request handle creation failed.
    PlatformFailed,
    /// Send, receive or read failed — includes timeouts and TLS
    /// failures, surfaced undifferentiated at this layer because the
    /// execute contract treats every one as transport failure.
    ExchangeFailed,
    /// Response body exceeded the safety bound — RFC 3161 tokens are
    /// small; anything huge is hostile or broken.
    ResponseTooLarge,
}

impl TransportError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::UnparseableEndpoint => "transport-endpoint-unparseable",
            Self::PlatformFailed => "transport-platform-failed",
            Self::ExchangeFailed => "transport-exchange-failed",
            Self::ResponseTooLarge => "transport-response-too-large",
        }
    }
}

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const TIMEOUT_MS: u32 = 15_000;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_INTERNET_SCHEME_HTTPS,
    WINHTTP_OPTION_RECEIVE_TIMEOUT, WINHTTP_OPTION_RESOLVE_TIMEOUT, WINHTTP_OPTION_SEND_TIMEOUT,
    URL_COMPONENTS, WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen,
    WinHttpOpenRequest, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetOption,
};

struct Handle(*mut core::ffi::c_void);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

/// Crack the endpoint with the platform parser — userinfo, IPv6
/// brackets and port edge cases are WinHTTP's problem, not a
/// hand-rolled parser's. HTTPS scheme enforced structurally.
fn crack_endpoint(url: &str) -> Result<(Vec<u16>, u16, Vec<u16>), TransportError> {
    let url_wide = wide(url);
    unsafe {
        let mut components = URL_COMPONENTS {
            dwStructSize: size_of::<URL_COMPONENTS>() as u32,
            dwSchemeLength: u32::MAX,
            dwHostNameLength: u32::MAX,
            dwUrlPathLength: u32::MAX,
            ..Default::default()
        };
        // Length-only fields request the component; lpsz pointers stay
        // null so they point into the cracked URL buffer itself.
        if WinHttpCrackUrl(
            url_wide.as_ptr(),
            0, // zero length = the string is null-terminated
            0,
            &mut components,
        ) == 0
        {
            return Err(TransportError::UnparseableEndpoint);
        }
        if components.nScheme != WINHTTP_INTERNET_SCHEME_HTTPS {
            return Err(TransportError::UnparseableEndpoint);
        }
        let host = std::slice::from_raw_parts(
            components.lpszHostName,
            components.dwHostNameLength as usize,
        )
        .to_vec();
        if host.is_empty() {
            return Err(TransportError::UnparseableEndpoint);
        }
        let mut path = std::slice::from_raw_parts(
            components.lpszUrlPath,
            components.dwUrlPathLength as usize,
        )
        .to_vec();
        if path.is_empty() {
            path.push(u16::from(b'/'));
        }
        // Null-terminate each piece for the WinHTTP wide-string APIs.
        let mut host = host;
        host.push(0);
        path.push(0);
        Ok((host, components.nPort, path))
    }
}

/// POST the query bytes to the plan-bound endpoint and return the
/// response body. One attempt, bounded time, no retry — the no-retry
/// rule is deliberate: timestamps are idempotent-neutral but audit
/// trails and TSA accounting are not.
pub fn post_timestamp_query(endpoint: &str, query: &[u8]) -> Result<Vec<u8>, TransportError> {
    let (host, port, path) = crack_endpoint(endpoint)?;
    unsafe {
        let agent = wide("signet-timestamp/1.0");
        let session = Handle(WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        ));
        if session.0.is_null() {
            return Err(TransportError::PlatformFailed);
        }
        // Bounded time at every stage — a hung TSA never hangs the
        // ceremony.
        let timeout = TIMEOUT_MS;
        for option in [
            WINHTTP_OPTION_RESOLVE_TIMEOUT,
            WINHTTP_OPTION_SEND_TIMEOUT,
            WINHTTP_OPTION_RECEIVE_TIMEOUT,
        ] {
            WinHttpSetOption(
                session.0,
                option,
                (&raw const timeout).cast(),
                size_of::<u32>() as u32,
            );
        }
        let connection = Handle(WinHttpConnect(session.0, host.as_ptr(), port, 0));
        if connection.0.is_null() {
            return Err(TransportError::PlatformFailed);
        }
        let verb = wide("POST");
        let request = Handle(WinHttpOpenRequest(
            connection.0,
            verb.as_ptr(),
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ));
        if request.0.is_null() {
            return Err(TransportError::PlatformFailed);
        }
        let headers = wide("Content-Type: application/timestamp-query");
        let sent = WinHttpSendRequest(
            request.0,
            headers.as_ptr(),
            u32::MAX, // negative length = null-terminated header string
            query.as_ptr() as *const core::ffi::c_void,
            query.len() as u32,
            query.len() as u32,
            0,
        );
        let received = sent != 0 && WinHttpReceiveResponse(request.0, std::ptr::null_mut()) != 0;
        let mut body = Vec::new();
        let mut exchange_ok = received;
        while exchange_ok {
            let mut chunk = [0u8; 8192];
            let mut read = 0u32;
            if WinHttpReadData(
                request.0,
                chunk.as_mut_ptr() as *mut core::ffi::c_void,
                chunk.len() as u32,
                &mut read,
            ) == 0
            {
                exchange_ok = false;
                break;
            }
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read as usize]);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(TransportError::ResponseTooLarge);
            }
        }
        if !exchange_ok {
            return Err(TransportError::ExchangeFailed);
        }
        Ok(body)
    }
}
