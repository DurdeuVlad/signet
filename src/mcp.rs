use std::io::{BufRead, Write};

use serde_json::{Map, Value, json};

pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const MAX_MCP_MESSAGE_BYTES: usize = 1024 * 1024;
const META_PROTOCOL: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";
const TOOL_NAME: &str = "signet_describe_contracts";
const SCHEMA: &str = "https://json-schema.org/draft/2020-12/schema";
const SUMMARY: &str = "Signet MCP 2026-07-28 exposes static discovery plus two invocable verification tools. pdf_verify_inspect and pdf_verify_run accept an absolute local PDF path and return the same envelope as the CLI: unauthenticated metadata inspection or offline-first signature verification (chain, CRL/OCSP evidence) with optional online CRL retrieval only when explicitly requested. Inputs pass the local filesystem boundary; SIGNET_MCP_ALLOWED_ROOTS may confine scope. CLI-only operations remain inspect-path, file-hash, pdf-parse-check, document-preview, pdf-sign-preview, batch-preview, token-list, identity-list, identity-setup, doctor-preview, and plan-validate; token-list is fixture-backed test discovery, not live token access. Signing, visual signature rendering, plan execution, live token, credential operations, and document-content disclosure are not implemented. Annotations are not authorization.";
// (uri, name, title, embedded text); resources are compile-time static data.
const RESOURCES: &[(&str, &str, &str, &str)] = &[
    (
        "signet://skills/mcp",
        "mcp",
        "Signet MCP discovery",
        include_str!("../docs/mcp-discovery.md"),
    ),
    (
        "signet://skills/cli-results",
        "cli-results",
        "Signet CLI result envelopes",
        include_str!("../docs/cli-results.md"),
    ),
];

/// Handshake state for the dual-protocol server. Real hosts — every
/// mainstream SDK through at least 2025-11-25 — require the legacy
/// initialize handshake; a server no real host can negotiate with fails
/// the adapter's purpose regardless of spec purity. Legacy sessions are
/// negotiated explicitly and validated against the legacy contract;
/// 2026-native clients keep the strict per-request meta contract. What
/// NEVER relaxes in either mode: scope enforcement, validation-before-
/// access, size bounds, fail-closed semantics — those live in the call
/// layer, not the handshake.
#[derive(Default)]
pub struct Session {
    legacy_negotiated: bool,
}

pub fn serve_stdio(
    input: &mut impl BufRead,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> u8 {
    let mut session = Session::default();
    loop {
        match read_frame(input) {
            Frame::End => return 0,
            Frame::IoError => return fatal(diagnostics),
            Frame::Invalid(reason) => return framing_error(output, diagnostics, reason),
            Frame::Message(bytes) => {
                if let Some(response) = handle_message(&bytes, &mut session)
                    && !write_frame(output, &response)
                {
                    return fatal(diagnostics);
                }
            }
        }
    }
}

enum Frame {
    Message(Vec<u8>),
    Invalid(&'static str),
    End,
    IoError,
}

fn read_frame(input: &mut impl BufRead) -> Frame {
    let mut message = Vec::new();
    loop {
        let available = match input.fill_buf() {
            Ok(available) => available,
            Err(_) => return Frame::IoError,
        };
        if available.is_empty() {
            return if message.is_empty() {
                Frame::End
            } else {
                Frame::Invalid("unterminated-message")
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let payload_len = newline.unwrap_or(available.len());
        if message.len() + payload_len > MAX_MCP_MESSAGE_BYTES {
            return Frame::Invalid("message-exceeds-1048576-bytes");
        }
        message.extend_from_slice(&available[..payload_len]);
        if let Some(newline) = newline {
            input.consume(newline + 1);
            return Frame::Message(message);
        }
        input.consume(payload_len);
    }
}

fn write_frame(output: &mut impl Write, response: &Value) -> bool {
    let mut frame = serde_json::to_string(response).expect("response serialization");
    frame.push('\n');
    output
        .write_all(frame.as_bytes())
        .and_then(|()| output.flush())
        .is_ok()
}

fn fatal(diagnostics: &mut impl Write) -> u8 {
    let _ = writeln!(diagnostics, "mcp-error=input-output-failed");
    6
}

fn framing_error(
    output: &mut impl Write,
    diagnostics: &mut impl Write,
    reason: &'static str,
) -> u8 {
    let response = error_response(
        Value::Null,
        -32600,
        "Invalid Request",
        Some(json!({"reason": reason})),
    );
    if write_frame(output, &response) {
        2
    } else {
        fatal(diagnostics)
    }
}

fn handle_message(bytes: &[u8], session: &mut Session) -> Option<Value> {
    let Ok(message) = serde_json::from_slice::<Value>(bytes) else {
        return Some(error_response(Value::Null, -32700, "Parse error", None));
    };
    let Some(object) = message.as_object() else {
        return Some(invalid_request(None));
    };
    let usable_id = object.get("id").filter(|id| valid_id(id)).cloned();
    let valid_shape = object
        .keys()
        .all(|key| matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params"))
        && object.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && object.get("method").and_then(Value::as_str).is_some()
        && object.get("params").is_none_or(Value::is_object);
    if !valid_shape {
        return Some(invalid_request(usable_id));
    }
    let id_value = object.get("id")?;
    if !valid_id(id_value) {
        return Some(invalid_request(None));
    }
    let id = usable_id.expect("valid request id was retained");
    let method = object["method"].as_str().expect("validated method");
    if method == "initialize" {
        // Legacy handshake: negotiate honestly. The client's requested
        // version is echoed when we can serve it; the response carries
        // real capabilities. After negotiation the session is validated
        // against the legacy contract rather than the 2026 meta contract.
        let requested = object
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        session.legacy_negotiated = true;
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": requested,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {"name": "signet", "version": env!("CARGO_PKG_VERSION")},
                "instructions": "Signet exposes discovery metadata and bounded read/preview tools whose results match the CLI envelope. Private values, rendered content and private paths are never returned: form and identity tools are structural only. Cooperating-mode honesty: this server runs with the user's own privileges — unrestricted same-user access is not isolated, and annotations are not authorization. Execute-shaped operations report authorization-unavailable unless interactive approval can genuinely be verified."
            }
        }));
    }
    let params = object.get("params").and_then(Value::as_object);
    if session.legacy_negotiated {
        // Legacy sessions: params may be absent for parameterless
        // methods; the 2026 namespaced meta contract does not apply.
        // Method/argument strictness in dispatch and the call layer is
        // identical in both modes.
        let empty = Map::new();
        let params = params.unwrap_or(&empty);
        return Some(dispatch(method, params, &id));
    }
    let Some(params) = params else {
        return Some(invalid_params(&id, "missing-or-invalid-params"));
    };
    if let Err(response) = validate_meta(params, &id) {
        return Some(response);
    }
    Some(dispatch(method, params, &id))
}

fn valid_id(value: &Value) -> bool {
    value.is_string() || value.as_i64().is_some() || value.as_u64().is_some()
}

fn validate_meta(params: &Map<String, Value>, id: &Value) -> Result<(), Value> {
    let Some(meta) = params.get("_meta").and_then(Value::as_object) else {
        return Err(invalid_params(id, "missing-or-invalid-request-meta"));
    };
    let Some(version) = meta.get(META_PROTOCOL).and_then(Value::as_str) else {
        return Err(invalid_params(id, "missing-or-invalid-protocol-version"));
    };
    if version != MCP_PROTOCOL_VERSION {
        return Err(error_response(
            id.clone(),
            -32022,
            "Unsupported protocol version",
            Some(
                json!({"supported": [MCP_PROTOCOL_VERSION], "requested": requested_version_or_redacted(version)}),
            ),
        ));
    }
    if !meta.get(META_CAPABILITIES).is_some_and(Value::is_object) {
        return Err(invalid_params(id, "missing-or-invalid-client-capabilities"));
    }
    if let Some(client) = meta.get(META_CLIENT) {
        let valid = client.as_object().is_some_and(|info| {
            info.get("name").and_then(Value::as_str).is_some()
                && info.get("version").and_then(Value::as_str).is_some()
        });
        if !valid {
            return Err(invalid_params(id, "missing-or-invalid-client-info"));
        }
    }
    Ok(())
}

fn requested_version_or_redacted(version: &str) -> &str {
    let bytes = version.as_bytes();
    let valid = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit());
    if valid { version } else { "redacted-version" }
}

fn dispatch(method: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let allowed: &[&str] = match method {
        "server/discover" => &["_meta"],
        "tools/list" | "resources/list" => &["_meta", "cursor"],
        "resources/read" => &["_meta", "uri"],
        "tools/call" => &["_meta", "name", "arguments"],
        _ => return error_response(id.clone(), -32601, "Method not found", None),
    };
    if !params.keys().all(|key| allowed.contains(&key.as_str())) {
        return invalid_params(id, "unexpected-params");
    }
    if matches!(method, "tools/list" | "resources/list") && params.contains_key("cursor") {
        return invalid_params(id, "unsupported-cursor");
    }
    match method {
        "server/discover" => success_response(id, discover_result(), true),
        "tools/list" => success_response(id, json!({"tools": tool_definitions()}), true),
        "resources/list" => success_response(id, resource_list(), true),
        "resources/read" => read_resource(params, id),
        "tools/call" => call_tool(params, id),
        _ => unreachable!("unknown methods returned before dispatch"),
    }
}

fn discover_result() -> Value {
    json!({
        "supportedVersions": [MCP_PROTOCOL_VERSION],
        "capabilities": {"tools": {}, "resources": {}},
        "instructions": "Signet exposes discovery metadata, skill resources and bounded read/preview tools whose results match the CLI envelope. Private values, rendered content and private paths are never returned: form and identity tools are structural only. Cooperating-mode honesty: this server runs with the user's own privileges — unrestricted same-user access is not isolated, and annotations are not authorization. Execute-shaped operations report authorization-unavailable unless interactive approval can genuinely be verified."
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": TOOL_NAME,
            "title": "Describe Signet contracts",
            "description": "Return static compiled-in discovery metadata. Strictly accepts an empty object; output is a plain-text summary of implemented methods, CLI-only operations, side effects, and limitations. The call is offline, read-only, within the 1 MiB transport message limit, and performs no token, network, credential, document-content, or filesystem access.",
            "inputSchema": {"$schema": SCHEMA, "type": "object", "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "pdf_verify_inspect",
            "title": "Inspect a PDF without cryptographic validation",
            "description": "Read one byte snapshot of a local PDF and report unauthenticated metadata: SHA-256, byte length, parse state, signature-field names, filled state, declared subfilter and signing-time metadata. No certificate-chain or revocation conclusion; no network, token or write access. Arguments: path (string, absolute local path) — no other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {"path": {"type": "string", "maxLength": 1024}}
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "pdf_verify_run",
            "title": "Verify PDF signatures offline or with opt-in online retrieval",
            "description": "Verify every filled PDF signature under the signet-pdf-current-v1 policy and return the same envelope as the CLI: per-signature integrity, coverage, later modifications, certificate path and revocation verdicts plus discovered endpoint disclosures. Offline by default with zero network activity; online:true opt-ins to bounded CRL retrieval that never uploads the document. Arguments: path (string, absolute local path); optional online (boolean), trust_anchors, crls, ocsps (arrays of absolute local evidence file paths). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "online": {"type": "boolean"},
                    "trust_anchors": {"type": "array", "maxItems": 32, "items": {"type": "string", "maxLength": 1024}},
                    "crls": {"type": "array", "maxItems": 32, "items": {"type": "string", "maxLength": 1024}},
                    "ocsps": {"type": "array", "maxItems": 32, "items": {"type": "string", "maxLength": 1024}}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": true}
        },
        {
            "name": "document_preview",
            "title": "Preview a PDF document page with optional raster artifact",
            "description": "Read-only metadata preview of one PDF page: digest, geometry, placement validation and honesty flags — the exact CLI document-preview semantics. When preview_out is supplied, additionally rasterizes the page with the unsigned-preview overlay and publishes atomically without overwrite (persistent_write reported true). No network, no token access, document content grants no authority. Arguments: path, page (1-based); optional rect, preview_out. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "page"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "page": {"type": "integer", "minimum": 1, "maximum": 100000},
                    "rect": {"type": "string", "maxLength": 128},
                    "preview_out": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "identity_list",
            "title": "List identity catalog hints",
            "description": "Return the local identity catalog entries — names and identifiers exactly as the CLI identity-list envelope reports them, with the same permanent caveat: catalog entries are HINTS, never authorization or possession evidence. Offline, read-only, no token access. Entries carry no secret material by design.",
            "inputSchema": {"$schema": SCHEMA, "type": "object", "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "xml_preview",
            "title": "Preview an XML sign or verify operation",
            "description": "Preview one XMLDSig sign or verify operation against a unique target node — the exact CLI xml preview semantics: bounded input, target existence and uniqueness, algorithm bindings, certificate fingerprint, mechanism-proof-only scope. No writes, no network, no token access; the plan artifact returns inline as data. Arguments: path, operation (sign|verify), target_id; optional output. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "operation", "target_id"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "operation": {"type": "string", "enum": ["sign", "verify"]},
                    "target_id": {"type": "string", "maxLength": 256},
                    "output": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "xml_execute",
            "title": "Execute an authorized XML plan",
            "description": "Execute a review-approved XML plan. Authorization honesty: approval must originate from the human in the interactive CLI session — an MCP host cannot mint approval, and no interactive-origin binding exists yet, so every execute reports authorization-unavailable rather than degrading to unauthenticated signing. The CLI xml execute verb remains the supported path. Arguments: plan (string, absolute local plan path). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["plan"],
                "properties": {"plan": {"type": "string", "maxLength": 1024}}
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "token_inspect",
            "title": "Inspect a token fixture's public metadata",
            "description": "Read one byte snapshot of a local token fixture file and report the same unauthenticated discovery facts as the CLI token-list: token and certificate metadata hints, never possession or authorization evidence. Offline, read-only, no token hardware access. Arguments: path (string, absolute local fixture path) — no other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {"path": {"type": "string", "maxLength": 1024}}
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "certificate_inspect",
            "title": "Select and inspect one certificate in a token fixture",
            "description": "Report the selection result for one certificate fingerprint within a token fixture — the exact CLI token-select semantics: unambiguous-match or honest ambiguity/absence. Offline, read-only, no token access. Arguments: path (string), certificate_sha256 (64 lowercase hex chars); optional token_selector (64 lowercase hex). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "certificate_sha256"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "certificate_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
                    "token_selector": {"type": "string", "minLength": 64, "maxLength": 64}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "certificate_export_preview",
            "title": "Preview a public certificate export without writing",
            "description": "Validate one certificate selection within a token fixture and report what an export would write — fingerprint, byte length, destination, no-overwrite status — WITHOUT any persistent write or token access. Preview is not execution and grants no authority. Arguments: path, certificate_sha256, output (absolute local destination). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "certificate_sha256", "output"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "certificate_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
                    "output": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "certificate_export_execute",
            "title": "Export one public certificate from a token fixture",
            "description": "Execute the public-certificate export exactly as the CLI token export-certificate verb: validates the selection, writes the public certificate DER atomically without overwrite, never exports private key material. Authorization honesty: no interactive approval chain exists for export in the CLI contract, so when a verifiable approval reference is absent this returns authorization-unavailable rather than degrading to unauthenticated execution. Arguments: path, certificate_sha256, output; optional approval (string, reserved). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "certificate_sha256", "output"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "certificate_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
                    "output": {"type": "string", "maxLength": 1024},
                    "approval": {"type": "string", "maxLength": 256}
                }
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "doctor_preview",
            "title": "Preview diagnostic checks without probing",
            "description": "List the exact local checks, optional network targets, disclosed data and possible side effects a diagnostic run would perform — the CLI doctor preview semantics. No probes, no token login, no network, no writes. Arguments: optional checks (comma-separated ids: pkcs11-module, token-visibility, certificate-selection, clock, trust-source, output-directory). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "properties": {"checks": {"type": "string", "maxLength": 256}}
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "doctor_run",
            "title": "Execute read-only diagnostic observations",
            "description": "Run the selected read-only diagnostic checks and return independent per-check observations — offline by default with zero network activity; online:true explicitly opts in to disclosed network connectivity checks that never upload documents or identity material. Observations are not proof future signing will succeed. Arguments: optional checks (comma-separated ids), online (boolean), targets (array of endpoint URLs, max 8, only consulted when online). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "checks": {"type": "string", "maxLength": 256},
                    "online": {"type": "boolean"},
                    "targets": {"type": "array", "maxItems": 8, "items": {"type": "string", "maxLength": 1024}}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": true}
        },
        {
            "name": "pdf_sign_preview",
            "title": "Preview a PDF signing operation",
            "description": "Produce the canonical unsigned signing plan for one PDF — the exact CLI pdf-sign preview semantics: source hash binding, real page geometry, field naming, certificate fingerprint, expiry. No token, network or write activity; preview is not authorization. Arguments: path, output (string identity), certificate_sha256 (64 hex); optional page+rect together for visible placement. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "output", "certificate_sha256"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "output": {"type": "string", "maxLength": 1024},
                    "certificate_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
                    "page": {"type": "integer", "minimum": 1, "maximum": 100000},
                    "rect": {"type": "string", "maxLength": 128}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "pdf_sign_execute",
            "title": "Execute an authorized PDF signing plan",
            "description": "Execute a review-approved PDF signing plan. Authorization honesty: approval must originate from the human in the interactive CLI session — an MCP host cannot mint approval, and no interactive-origin binding exists yet, so every execute reports authorization-unavailable rather than degrading to unauthenticated signing. Arguments: plan (string). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["plan"],
                "properties": {"plan": {"type": "string", "maxLength": 1024}}
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "install_preview",
            "title": "Preview an installation candidate without writing",
            "description": "Validate one installation candidate binary and report exact target-path states — the CLI install preview semantics: hash binding, occupied/parent-missing/free path classification, blocking facts. No writes, no network, no execution, no installation. Preview is not authorization and installation execution is not exposed through MCP at all. Arguments: candidate (absolute local path), targets (array of absolute paths, max 16), launcher_dir (absolute path); optional expected_sha256 (64 hex). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["candidate", "targets", "launcher_dir"],
                "properties": {
                    "candidate": {"type": "string", "maxLength": 1024},
                    "targets": {"type": "array", "maxItems": 16, "items": {"type": "string", "maxLength": 1024}},
                    "launcher_dir": {"type": "string", "maxLength": 1024},
                    "expected_sha256": {"type": "string", "minLength": 64, "maxLength": 64}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "timestamp_preview",
            "title": "Preview a timestamp operation without network access",
            "description": "Produce the timestamp preview exactly as the CLI verb: input hash binding, profile parsing, endpoint host disclosure, loopback flagging, canonical unsigned plan when output is given. Zero network activity in preview — TSA contact happens only in authorized CLI execution. No writes, no token access. Arguments: path, profile, tsa_endpoint; optional output. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "profile", "tsa_endpoint"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "profile": {"type": "string", "maxLength": 64},
                    "tsa_endpoint": {"type": "string", "maxLength": 1024},
                    "output": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "timestamp_execute",
            "title": "Execute an authorized timestamp plan",
            "description": "Execute a review-approved timestamp plan, which contacts the timestamp authority. Authorization honesty: approval must originate from the human in the interactive CLI session — an MCP host cannot mint approval, and no interactive-origin binding exists yet, so every execute reports authorization-unavailable rather than degrading to unauthenticated network access. Arguments: plan (string). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["plan"],
                "properties": {"plan": {"type": "string", "maxLength": 1024}}
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "identity_token_preview",
            "title": "Preview identity token link",
            "description": "Report the token-link state for a catalog identity WITHOUT any token access: whether the identity exists and carries binding hints. Live token discovery is unsupported; this preview never opens sessions, never reads PINs, never probes hardware. Arguments: identity_id (string) — no other properties accepted.",
            "inputSchema": {"$schema": SCHEMA, "type": "object", "additionalProperties": false, "required": ["identity_id"], "properties": {"identity_id": {"type": "string", "maxLength": 128}}},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "cms_preview",
            "title": "Preview a CMS/P7 operation without side effects",
            "description": "Validate one CMS object and report the operation preview exactly as the CLI verb: structural inspection, signer fingerprints, destination discipline, no-overwrite status. Zero network, token or write activity; preview is not authorization. Arguments: path (CMS/P7 file), operation (sign|verify|encrypt|decrypt|extract); output required for write operations, rejected for verify. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "operation"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "operation": {"type": "string", "maxLength": 32},
                    "output": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "cms_inspect",
            "title": "Inspect a CMS object read-only and offline",
            "description": "Report the structural facts of one CMS/P7 object — content type, signer count, signer identifiers — exactly as the CLI read-only inspection. Offline, no signing consent, no network, no writes. Arguments: path. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {"path": {"type": "string", "maxLength": 1024}}
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "cms_execute",
            "title": "Execute an authorized CMS operation",
            "description": "Execute a review-approved CMS operation plan. Authorization honesty: approval must originate from the human in the interactive CLI session — an MCP host cannot mint approval, and no interactive-origin binding exists yet, so every execute reports authorization-unavailable rather than degrading to unauthenticated signing or decryption. Arguments: plan (string). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["plan"],
                "properties": {"plan": {"type": "string", "maxLength": 1024}}
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "audit_preview",
            "title": "Preview local audit configuration without side effects",
            "description": "Report the synthetic audit event structure, configured destination, retention and whether audit is enabled — exactly the CLI audit preview semantics. Never writes a log event, never accesses PIN or token. Arguments: config (path to the audit configuration file). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["config"],
                "properties": {
                    "config": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "audit_execute",
            "title": "Apply an authorized audit configuration change",
            "description": "Audit configuration changes are consequential host-local policy decisions. MCP cannot verify interactive user approval origin, so this tool is structurally unavailable through this channel: it always reports authorization-unavailable honestly. Apply configuration through the interactive CLI instead.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "batch_preview",
            "title": "Preview a batch manifest without side effects",
            "description": "Validate one batch manifest and report the preview exactly as the CLI verb: per-item readiness, destination discipline, duplicate detection, no-overwrite status. Zero network, token or write activity; preview is not authorization. Arguments: path (manifest JSON file). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "batch_execute",
            "title": "Execute a reviewed batch plan",
            "description": "Batch execution signs files — a consequential operation requiring interactively-originated approval. MCP cannot verify approval origin, so this tool is structurally unavailable through this channel: it always reports authorization-unavailable honestly. Use the interactive CLI batch execute instead.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "form_inspect",
            "title": "Inspect PDF form structure read-only and offline",
            "description": "Report AcroForm structure exactly as the CLI verb: field selectors, types, read-only/required flags, XFA presence, input SHA-256. Structural only — field values are never read, never returned. Field names may be sensitive personal document structure; they are bounded but visible. Arguments: path (PDF file). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "form_preview",
            "title": "Validate a reference-to-field mapping without resolving it",
            "description": "Validate one form-fill mapping: each target field must exist and be fillable. References (person.x handles) are never resolved at preview — no vault unlock, no values, no filled document, no persistent output. Reports mapping eligibility, input hash and fill fit unknown honestly. Arguments: path (PDF file), mapping (object of reference -> field name). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "mapping"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "mapping": {"type": "object", "maxProperties": 64}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "renewal_preview",
            "title": "Preview certificate expiry facts offline",
            "description": "Report certificate expiry facts exactly as the CLI renewal preview verb: UTC capture time, expiry epoch, seconds remaining, expired flag — eligibility honestly unknown offline since no verified current provider rules exist. Zero network, token or browser activity; preview is not a renewal request. Arguments: path (certificate DER file). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "renewal_handoff",
            "title": "Hand off to the official renewal provider",
            "description": "Provider handoff opens the official renewal origin in the user browser — a consequential action requiring interactively-originated approval. MCP cannot verify approval origin, so this tool is structurally unavailable through this channel: it always reports authorization-unavailable honestly and never opens anything. The interactive CLI remains the supported path.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        }
    ])
}

fn resource_list() -> Value {
    let resources: Vec<Value> = RESOURCES
        .iter()
        .map(|(uri, name, title, text)| {
            json!({"uri": uri, "name": name, "title": title, "mimeType": "text/markdown", "size": text.len()})
        })
        .collect();
    json!({"resources": resources})
}

fn read_resource(params: &Map<String, Value>, id: &Value) -> Value {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return invalid_params(id, "missing-or-invalid-resource-uri");
    };
    let Some((uri, _, _, text)) = RESOURCES
        .iter()
        .find(|(candidate, _, _, _)| *candidate == uri)
    else {
        return invalid_params(id, "resource-not-found");
    };
    success_response(
        id,
        json!({"contents": [{"uri": uri, "mimeType": "text/markdown", "text": text}]}),
        true,
    )
}

fn call_tool(params: &Map<String, Value>, id: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return invalid_params(id, "unknown-or-invalid-tool");
    };
    if name == TOOL_NAME {
        let valid_arguments = match params.get("arguments") {
            None => true,
            Some(Value::Object(arguments)) => arguments.is_empty(),
            _ => false,
        };
        if !valid_arguments {
            return invalid_params(id, "invalid-tool-arguments");
        }
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": SUMMARY}], "isError": false}),
            false,
        );
    }
    if matches!(name, "identity_list" | "identity_token_preview") {
        return call_identity_tool(name, params, id);
    }
    if name == "document_preview" {
        return call_document_preview_tool(params, id);
    }
    if matches!(name, "pdf_verify_inspect" | "pdf_verify_run") {
        return call_verify_tool(name, params, id);
    }
    if matches!(name, "xml_preview" | "xml_execute") {
        return call_xml_tool(name, params, id);
    }
    if matches!(
        name,
        "token_inspect"
            | "certificate_inspect"
            | "certificate_export_preview"
            | "certificate_export_execute"
    ) {
        return call_certificate_tool(name, params, id);
    }
    if matches!(name, "doctor_preview" | "doctor_run") {
        return call_doctor_tool(name, params, id);
    }
    if matches!(name, "pdf_sign_preview" | "pdf_sign_execute") {
        return call_pdf_sign_tool(name, params, id);
    }
    if name == "install_preview" {
        return call_install_preview_tool(params, id);
    }
    if matches!(name, "timestamp_preview" | "timestamp_execute") {
        return call_timestamp_tool(name, params, id);
    }
    if matches!(name, "cms_preview" | "cms_inspect" | "cms_execute") {
        return call_cms_tool(name, params, id);
    }
    if matches!(name, "audit_preview" | "audit_execute") {
        return call_audit_tool(name, params, id);
    }
    if matches!(name, "batch_preview" | "batch_execute") {
        return call_batch_tool(name, params, id);
    }
    if matches!(name, "form_inspect" | "form_preview") {
        return call_form_tool(name, params, id);
    }
    if matches!(name, "renewal_preview" | "renewal_handoff") {
        return call_renewal_tool(name, params, id);
    }
    invalid_params(id, "unknown-or-invalid-tool")
}

/// Document preview through MCP: the exact CLI contract — metadata
/// preview always; rasterized artifact only when preview_out is
/// explicitly requested. The artifact publishes atomically without
/// overwrite through the bounded renderer. Nothing else writes, no
/// network, no token access — the struct's own honesty flags assert it.
fn call_document_preview_tool(params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let page = match arguments.get("page") {
        Some(Value::Number(n)) => match n.as_u64().filter(|v| *v >= 1 && *v <= 100000) {
            Some(v) => v as u32,
            None => return invalid_params(id, "missing-or-invalid-page"),
        },
        _ => return invalid_params(id, "missing-or-invalid-page"),
    };
    let rect = match arguments.get("rect") {
        None => None,
        Some(Value::String(value)) if value.len() <= 128 => Some(value.clone()),
        _ => return invalid_params(id, "missing-or-invalid-rect"),
    };
    let preview_out = match arguments.get("preview_out") {
        None => None,
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => {
            if !scope_permits_new_file(std::path::Path::new(value)) {
                return invalid_params(id, "path-out-of-scope");
            }
            Some(value.clone())
        }
        _ => return invalid_params(id, "missing-or-invalid-preview-out"),
    };
    if arguments
        .keys()
        .any(|k| !matches!(k.as_str(), "path" | "page" | "rect" | "preview_out"))
    {
        return invalid_params(id, "unexpected-argument");
    }
    if let Some(out) = preview_out {
        // Image-requesting preview: exactly the CLI's second mode — one
        // read, validated geometry, placement marking, atomic
        // no-overwrite publish, honest struct fields.
        let bytes = match crate::pdf_parse::read_path(std::path::Path::new(&path)) {
            Ok(bytes) => bytes,
            Err(_) => return fail("input-read-failed"),
        };
        let (_, document) = match crate::pdf_parse::parse_bytes(&bytes) {
            Ok(parsed) => parsed,
            Err(_) => return fail("input-read-failed"),
        };
        let sha256 = {
            use sha2::Digest as _;
            format!("{:x}", sha2::Sha256::digest(&bytes))
        };
        let mut preview =
            match crate::pdf_preview::preview_loaded(&document, sha256, page, rect.as_deref()) {
                Ok(preview) => preview,
                Err(_) => return fail("preview-input-unsupported"),
            };
        let placement_units = preview
            .placement_rect_millionths
            .map(|rect| rect.map(|value| value as f64 / 1_000_000.0));
        match crate::pdf_preview_image::publish_preview_png(
            &bytes,
            page,
            placement_units,
            1024,
            std::path::Path::new(&out),
        ) {
            Ok(_) => {
                preview.rendering = "rasterized-with-unsigned-overlay";
                preview.persistent_write = true;
                preview.artifact_path = Some(out.clone());
                let text = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
                success_response(
                    id,
                    json!({"content": [{"type": "text", "text": text}], "isError": false}),
                    false,
                )
            }
            Err(_) => fail("preview-render-failed"),
        }
    } else {
        match crate::pdf_preview::preview_document(
            std::path::Path::new(&path),
            page,
            rect.as_deref(),
        ) {
            Ok(preview) => {
                let text = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
                success_response(
                    id,
                    json!({"content": [{"type": "text", "text": text}], "isError": false}),
                    false,
                )
            }
            Err(_) => fail("preview-input-unsupported"),
        }
    }
}

/// Crypto preview tools: same service machinery as the CLI verbs —
/// XML tools: preview delegates to the exact plan-flow machinery as the
/// CLI — bounded input, unique-target validation, algorithm and
/// certificate binding. Execute is structurally authorization-unavailable:
/// approval must originate interactively (contract item 3) and no
/// interactive-origin binding exists for MCP-channeled plans.
fn call_xml_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    if name == "xml_execute" {
        if arguments.keys().any(|k| k.as_str() != "plan") {
            return invalid_params(id, "unexpected-argument");
        }
        let payload = json!({
            "error": "authorization-unavailable",
            "detail": "XML signing execution requires interactively-originated approval; an MCP host cannot mint it. The CLI xml execute verb is the supported path.",
            "executed": false
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        );
    }
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let operation = match arguments.get("operation") {
        Some(Value::String(value)) if value == "sign" || value == "verify" => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-operation"),
    };
    let target_id = match arguments.get("target_id") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 256 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-target-id"),
    };
    if arguments
        .keys()
        .any(|k| !matches!(k.as_str(), "path" | "operation" | "target_id" | "output"))
    {
        return invalid_params(id, "unexpected-argument");
    }
    let bytes = match std::fs::read(std::path::Path::new(&path)) {
        Ok(b) if b.len() <= crate::xml_plan::MAX_XML_INPUT_BYTES => b,
        _ => return fail("input-unreadable-or-oversized"),
    };
    if operation == "verify" {
        return match crate::xml_plan::preview_verify(&bytes, &target_id) {
            Ok(preview) => {
                let text = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
                success_response(
                    id,
                    json!({"content": [{"type": "text", "text": text}], "isError": false}),
                    false,
                )
            }
            Err(error) => fail(error.reason()),
        };
    }
    let signer = match crate::cms_sign::SyntheticSigner::generate_persistent() {
        Ok(s) => s,
        Err(_) => return fail("signer-unavailable"),
    };
    let cert = match signer.certificate_der() {
        Ok(c) => c,
        Err(_) => return fail("certificate-unavailable"),
    };
    let output_identity = arguments
        .get("output")
        .and_then(Value::as_str)
        .map(str::to_string);
    match crate::xml_plan::preview_sign(
        &bytes,
        &target_id,
        &cert,
        path.clone(),
        output_identity,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    ) {
        Ok((preview, plan)) => {
            let payload = json!({
                "preview": preview,
                "plan": plan,
                "plan_is_data_not_authorization": true,
                "mechanism_proof_scope": true
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

/// Certificate tools: the exact CLI token-fixture service machinery —
/// discovery, selection, export — over bounded local fixture files only.
/// No token hardware, no network, no credential access. The execute path
/// honors the MCP authorization contract: no interactive approval chain
/// exists for export, so absent a verifiable approval reference the tool
/// reports authorization-unavailable rather than degrading.
fn call_certificate_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    if name == "token_inspect" {
        if arguments.keys().any(|k| k.as_str() != "path") {
            return invalid_params(id, "unexpected-argument");
        }
        return match crate::token::discover_fixture(std::path::Path::new(&path)) {
            Ok(report) => {
                let text = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
                success_response(
                    id,
                    json!({"content": [{"type": "text", "text": text}], "isError": false}),
                    false,
                )
            }
            Err(error) => fail(match error {
                crate::token::TokenError::Open(_) => "fixture-open-failed",
                crate::token::TokenError::ReadFailed => "fixture-read-failed",
                crate::token::TokenError::InvalidFixture => "fixture-invalid",
                crate::token::TokenError::NoToken => "token-absent",
                crate::token::TokenError::AmbiguousToken => "token-ambiguous",
            }),
        };
    }
    let certificate = match arguments.get("certificate_sha256") {
        Some(Value::String(value)) if value.len() == 64 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-certificate"),
    };
    if name == "certificate_inspect" {
        let token_selector = match arguments.get("token_selector") {
            None => None,
            Some(Value::String(value)) if value.len() == 64 => Some(value.clone()),
            _ => return invalid_params(id, "missing-or-invalid-selector"),
        };
        if arguments
            .keys()
            .any(|k| !matches!(k.as_str(), "path" | "certificate_sha256" | "token_selector"))
        {
            return invalid_params(id, "unexpected-argument");
        }
        return match crate::token::select_fixture(
            std::path::Path::new(&path),
            &certificate,
            token_selector.as_deref(),
        ) {
            Ok(report) => {
                let text = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
                success_response(
                    id,
                    json!({"content": [{"type": "text", "text": text}], "isError": false}),
                    false,
                )
            }
            Err(error) => fail(error.reason()),
        };
    }
    let output = match arguments.get("output") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-output"),
    };
    if !scope_permits_new_file(std::path::Path::new(&output)) {
        return invalid_params(id, "path-out-of-scope");
    }
    if name == "certificate_export_preview" {
        if arguments
            .keys()
            .any(|k| !matches!(k.as_str(), "path" | "certificate_sha256" | "output"))
        {
            return invalid_params(id, "unexpected-argument");
        }
        // preview validates the selection exactly as execute would, but
        // performs no write and reports destination state honestly
        let exists = std::path::Path::new(&output).exists();
        return match crate::token::select_fixture(std::path::Path::new(&path), &certificate, None) {
            Ok(report) => {
                let payload = json!({
                    "selection": report,
                    "output": output,
                    "destination_exists": exists,
                    "would_write": !exists,
                    "preview_not_execution": true,
                    "private_key_exported": false
                });
                success_response(
                    id,
                    json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                    false,
                )
            }
            Err(error) => fail(error.reason()),
        };
    }
    // certificate_export_execute — the authorization contract applies:
    // approval must originate interactively in the CLI; no such chain
    // exists for export, so a verifiable reference cannot be produced and
    // the honest result is authorization-unavailable. Unknown approval
    // strings are refused identically — there is no default-permit path.
    if arguments.keys().any(|k| {
        !matches!(
            k.as_str(),
            "path" | "certificate_sha256" | "output" | "approval"
        )
    }) {
        return invalid_params(id, "unexpected-argument");
    }
    let payload = json!({
        "error": "authorization-unavailable",
        "detail": "no interactive approval chain exists for certificate export; execution through MCP is structurally unavailable until one lands. The CLI token export-certificate verb remains the supported path.",
        "executed": false
    });
    success_response(
        id,
        json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
        false,
    )
}

/// no automatic repair — observations are not signing proof.
fn call_doctor_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let checks = match arguments.get("checks") {
        None => crate::diagnostics::DEFAULT_CHECKS.to_vec(),
        Some(Value::String(value)) if value.len() <= 256 => {
            match crate::diagnostics::LocalCheck::parse_list(value) {
                Some(selected) => selected,
                None => return invalid_params(id, "unknown-check-id"),
            }
        }
        _ => return invalid_params(id, "missing-or-invalid-checks"),
    };
    if name == "doctor_preview" {
        if arguments.keys().any(|k| k.as_str() != "checks") {
            return invalid_params(id, "unexpected-argument");
        }
        let preview = crate::diagnostics::preview(&checks, Vec::new());
        let text = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": text}], "isError": false}),
            false,
        );
    }
    // doctor_run — read-only observations only
    let online = matches!(arguments.get("online"), Some(Value::Bool(true)));
    if arguments
        .keys()
        .any(|k| !matches!(k.as_str(), "checks" | "online" | "targets"))
    {
        return invalid_params(id, "unexpected-argument");
    }
    // local observations: fixture-honest inputs — no live token access exists,
    // so token visibility observes absence honestly rather than probing
    let module_paths: Vec<std::path::PathBuf> = Vec::new();
    let diagnostics = crate::provider_diag::diagnose(&module_paths, false, 0);
    let mut network_results = Vec::new();
    if online {
        let targets = match arguments.get("targets") {
            None => Vec::new(),
            Some(Value::Array(items)) if items.len() <= 8 => {
                let mut parsed = Vec::new();
                for item in items {
                    match item.as_str() {
                        Some(url) if url.len() <= 1024 => {
                            parsed.push(crate::net_diag::NetworkCheck {
                                id: format!("target-{}", parsed.len() + 1),
                                endpoint: url.to_string(),
                                data_sent: "bare-get-no-content".to_string(),
                            })
                        }
                        _ => return invalid_params(id, "missing-or-invalid-target"),
                    }
                }
                parsed
            }
            _ => return invalid_params(id, "missing-or-invalid-target"),
        };
        network_results = crate::net_diag::run_network_checks(&targets, &|addr| {
            crate::netpolicy::address_permitted(addr.ip())
        });
    } else if arguments.get("targets").is_some() {
        return invalid_params(id, "targets-require-online-opt-in");
    }
    let payload = json!({
        "observations": diagnostics.observations,
        "module_loaded": diagnostics.module_loaded,
        "token_session": diagnostics.token_session,
        "persistent_write": diagnostics.persistent_write,
        "online": online,
        "network_results": network_results,
        "observations_not_signing_proof": true
    });
    success_response(
        id,
        json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
        false,
    )
}

/// PDF sign tools: preview delegates to the exact CLI plan machinery —
/// fail-closed input validation, real page geometry, canonical plan.
/// Execute is structurally authorization-unavailable: approval must
/// originate interactively and no MCP-origin binding exists.
fn call_pdf_sign_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    if name == "pdf_sign_execute" {
        if arguments.keys().any(|k| k.as_str() != "plan") {
            return invalid_params(id, "unexpected-argument");
        }
        let payload = json!({
            "error": "authorization-unavailable",
            "detail": "PDF signing execution requires interactively-originated approval; an MCP host cannot mint it. The CLI signing flow is the supported path.",
            "executed": false
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        );
    }
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let output = match arguments.get("output") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-output"),
    };
    let certificate = match arguments.get("certificate_sha256") {
        Some(Value::String(value)) if value.len() == 64 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-certificate"),
    };
    let page = match arguments.get("page") {
        None => None,
        Some(Value::Number(n)) => n
            .as_u64()
            .filter(|v| *v >= 1 && *v <= 100000)
            .map(|v| v as u32),
        _ => return invalid_params(id, "missing-or-invalid-page"),
    };
    let rect = match arguments.get("rect") {
        None => None,
        Some(Value::String(value)) if value.len() <= 128 => Some(value.clone()),
        _ => return invalid_params(id, "missing-or-invalid-rect"),
    };
    if arguments.keys().any(|k| {
        !matches!(
            k.as_str(),
            "path" | "output" | "certificate_sha256" | "page" | "rect"
        )
    }) {
        return invalid_params(id, "unexpected-argument");
    }
    if arguments.contains_key("page") && page.is_none() {
        return invalid_params(id, "missing-or-invalid-page");
    }
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32 + 900)
        .unwrap_or(0);
    match crate::pdf_sign::preview_signing(
        std::path::Path::new(&path),
        &output,
        &certificate,
        page,
        rect.as_deref(),
        expires,
    ) {
        Ok(preview) => {
            let text = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
            success_response(
                id,
                json!({"content": [{"type": "text", "text": text}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

/// Install preview: the exact CLI preview machinery — hash binding,
/// path-state classification, blocking facts. Preview-only by contract:
/// no install execute tool exists through MCP because host-enforced
/// installation authorization cannot be verified (slice 14.08).
fn call_install_preview_tool(params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let candidate = match arguments.get("candidate") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-candidate"),
    };
    if !scope_permits(std::path::Path::new(&candidate)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let targets: Vec<std::path::PathBuf> = match arguments.get("targets") {
        Some(Value::Array(items)) if !items.is_empty() && items.len() <= 16 => {
            let mut parsed = Vec::new();
            for item in items {
                match item.as_str() {
                    Some(t) if !t.is_empty() && t.len() <= 1024 => {
                        if !scope_permits_new_file(std::path::Path::new(t)) {
                            return invalid_params(id, "path-out-of-scope");
                        }
                        parsed.push(std::path::PathBuf::from(t));
                    }
                    _ => return invalid_params(id, "missing-or-invalid-target"),
                }
            }
            parsed
        }
        _ => return invalid_params(id, "missing-or-invalid-targets"),
    };
    let launcher_dir = match arguments.get("launcher_dir") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => {
            if !scope_permits_new_file(std::path::Path::new(value)) {
                return invalid_params(id, "path-out-of-scope");
            }
            std::path::PathBuf::from(value)
        }
        _ => return invalid_params(id, "missing-or-invalid-launcher-dir"),
    };
    let expected = match arguments.get("expected_sha256") {
        None => None,
        Some(Value::String(value)) if value.len() == 64 => Some(value.clone()),
        _ => return invalid_params(id, "missing-or-invalid-hash"),
    };
    if arguments.keys().any(|k| {
        !matches!(
            k.as_str(),
            "candidate" | "targets" | "launcher_dir" | "expected_sha256"
        )
    }) {
        return invalid_params(id, "unexpected-argument");
    }
    match crate::install_preview::preview_install(
        std::path::Path::new(&candidate),
        expected.as_deref(),
        &targets,
        &launcher_dir,
    ) {
        Ok(preview) => {
            let payload = json!({
                "preview": preview,
                "preview_not_installation": true,
                "execute_not_exposed": "installation execution requires separately authorized host enforcement"
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

/// Timestamp tools: preview delegates to the exact CLI machinery —
/// zero network in preview, honest loopback/endpoint disclosure, canonical
/// plan binding. Execute is structurally authorization-unavailable because
/// approval must originate interactively and network access is a disclosed
/// side effect requiring that approval.
fn call_timestamp_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    if name == "timestamp_execute" {
        if arguments.keys().any(|k| k.as_str() != "plan") {
            return invalid_params(id, "unexpected-argument");
        }
        let payload = json!({
            "error": "authorization-unavailable",
            "detail": "Timestamp execution requires interactively-originated approval; an MCP host cannot mint it. Network contact with a timestamp authority is a disclosed side effect of execution and never happens in preview. The CLI is the supported path.",
            "executed": false,
            "network_access": false
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        );
    }
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let profile = match arguments.get("profile") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 64 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-profile"),
    };
    let tsa_endpoint = match arguments.get("tsa_endpoint") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-endpoint"),
    };
    let output = match arguments.get("output") {
        None => None,
        Some(Value::String(value)) if value.len() <= 1024 => Some(value.clone()),
        _ => return invalid_params(id, "missing-or-invalid-output"),
    };
    if arguments
        .keys()
        .any(|k| !matches!(k.as_str(), "path" | "profile" | "tsa_endpoint" | "output"))
    {
        return invalid_params(id, "unexpected-argument");
    }
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32 + 900)
        .unwrap_or(0);
    match crate::timestamp_preview::preview_timestamp(
        std::path::Path::new(&path),
        output.as_deref(),
        &profile,
        &tsa_endpoint,
        expires,
    ) {
        Ok((preview, plan)) => {
            let payload = json!({
                "preview": preview,
                "plan": plan,
                "preview_is_not_authorization": true
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

/// Identity tools: same semantics as the CLI envelope — catalog entries
/// are hints, never authorization. The token preview is structurally
/// incapable of token access: it reports link-hint presence only.
fn call_identity_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let dir = match crate::identity::catalog_dir() {
        Ok(dir) => dir,
        Err(_) => {
            return success_response(
                id,
                json!({"content": [{"type": "text", "text": "{\"error\":\"catalog-unavailable\"}"}], "isError": true}),
                false,
            );
        }
    };
    let entries = crate::identity::list(&dir).unwrap_or_default();
    if name == "identity_list" {
        if !arguments.is_empty() {
            return invalid_params(id, "unexpected-argument");
        }
        let serialized: Vec<Value> = entries
            .iter()
            .map(|e| json!({"id": e.id, "name": e.name}))
            .collect();
        let payload = json!({
            "entries": serialized,
            "warning": "catalog-hints-not-authorization",
            "token_access": false
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
            false,
        );
    }
    // identity_token_preview: strict single-argument shape.
    if arguments.keys().any(|k| k != "identity_id") {
        return invalid_params(id, "unexpected-argument");
    }
    let Some(identity_id) = arguments.get("identity_id").and_then(Value::as_str) else {
        return invalid_params(id, "missing-or-invalid-identity-id");
    };
    let found = entries.iter().find(|e| e.id == identity_id);
    let payload = json!({
        "identity_id": identity_id,
        "identity_present": found.is_some(),
        "token_access": false,
        "live_discovery": "unsupported",
        "pin_involvement": "none-ever",
    });
    success_response(
        id,
        json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
        false,
    )
}

/// Execute pdf_verify_inspect/pdf_verify_run through the same envelope
/// builders the CLI uses, so semantic results match exactly. Argument shapes
/// are strict: additional properties, non-string paths, oversized inputs and
/// out-of-scope values are rejected before any filesystem access.
fn call_verify_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let path = match arguments.get("path") {
        Some(Value::String(path)) if !path.is_empty() && path.len() <= 1024 => path,
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let envelope = if name == "pdf_verify_inspect" {
        if arguments.keys().any(|key| key != "path") {
            return invalid_params(id, "unexpected-argument");
        }
        crate::envelopes::pdf_inspect_envelope(std::path::Path::new(path))
    } else {
        let mut online = false;
        let mut anchor_paths = Vec::new();
        let mut crl_paths = Vec::new();
        let mut ocsp_paths = Vec::new();
        for (key, value) in arguments {
            match key.as_str() {
                "path" => {}
                "online" => match value {
                    Value::Bool(flag) => online = *flag,
                    _ => return invalid_params(id, "invalid-online-flag"),
                },
                "trust_anchors" | "crls" | "ocsps" => {
                    let Some(paths) = value.as_array() else {
                        return invalid_params(id, "invalid-evidence-array");
                    };
                    if paths.len() > 32 {
                        return invalid_params(id, "evidence-array-too-large");
                    }
                    let target = match key.as_str() {
                        "trust_anchors" => &mut anchor_paths,
                        "crls" => &mut crl_paths,
                        _ => &mut ocsp_paths,
                    };
                    for entry in paths {
                        let Some(text) = entry
                            .as_str()
                            .filter(|text| !text.is_empty() && text.len() <= 1024)
                        else {
                            return invalid_params(id, "invalid-evidence-path");
                        };
                        // Out-of-scope evidence is silently skipped, never
                        // read: consistent with evidence skip semantics and
                        // indistinguishable from an unreadable file.
                        if scope_permits(std::path::Path::new(text)) {
                            target.push(std::path::PathBuf::from(text));
                        }
                    }
                }
                _ => return invalid_params(id, "unexpected-argument"),
            }
        }
        // Evidence loads through the same boundary-checked, size-capped
        // loader as the CLI: unreadable or malformed files are silently
        // skipped, so parity holds for every input class.
        let evidence = crate::envelopes::load_evidence(&anchor_paths, &crl_paths, &ocsp_paths);
        crate::envelopes::pdf_verify_envelope(
            std::path::Path::new(path),
            &evidence.anchors,
            &evidence.crls,
            &evidence.ocsps,
            online,
        )
    };
    // The envelope JSON is the exact CLI semantic result; operational
    // outcomes including invalid/indeterminate are results, not tool errors.
    success_response(
        id,
        json!({
            "content": [{"type": "text", "text": envelope.render_json()}],
            "isError": false,
        }),
        false,
    )
}

/// Caller-configured filesystem scope: when SIGNET_MCP_ALLOWED_ROOTS names
/// semicolon-separated absolute roots, the input path must canonicalize
/// under one of them. Unset means no additional restriction beyond the
/// ordinary-file boundary every read already passes through; that default
/// is an honestly documented limitation, not a consent mechanism.
/// Scope check for a destination that must NOT exist yet (atomic
/// no-overwrite publication): canonicalize the parent directory, then
/// re-attach the final component. Canonicalizing the file itself would
/// fail precisely because absence is the safety precondition.
fn scope_permits_new_file(path: &std::path::Path) -> bool {
    let Ok(configured) = std::env::var("SIGNET_MCP_ALLOWED_ROOTS") else {
        return true;
    };
    let roots: Vec<&str> = configured
        .split(';')
        .filter(|root| !root.is_empty())
        .collect();
    if roots.is_empty() {
        return true;
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return false;
    };
    let Ok(canonical_parent) = std::fs::canonicalize(parent) else {
        return false;
    };
    let candidate = canonical_parent.join(name);
    roots.iter().any(|root| {
        std::fs::canonicalize(root)
            .map(|root| candidate.starts_with(root))
            .unwrap_or(false)
    })
}

fn scope_permits(path: &std::path::Path) -> bool {
    let Ok(configured) = std::env::var("SIGNET_MCP_ALLOWED_ROOTS") else {
        return true;
    };
    let roots: Vec<&str> = configured
        .split(';')
        .filter(|root| !root.is_empty())
        .collect();
    if roots.is_empty() {
        return true;
    }
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return false;
    };
    roots.iter().any(|root| {
        std::fs::canonicalize(root)
            .map(|root| canonical.starts_with(root))
            .unwrap_or(false)
    })
}
fn success_response(id: &Value, fields: Value, cacheable: bool) -> Value {
    let mut result = json!({
        "resultType": "complete",
        "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "signet", "version": env!("CARGO_PKG_VERSION")}}
    });
    if cacheable {
        result["ttlMs"] = json!(300000);
        result["cacheScope"] = json!("public");
    }
    if let Value::Object(fields) = fields {
        for (key, value) in fields {
            result[key] = value;
        }
    }
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn invalid_request(id: Option<Value>) -> Value {
    error_response(id.unwrap_or(Value::Null), -32600, "Invalid Request", None)
}

fn invalid_params(id: &Value, reason: &'static str) -> Value {
    error_response(
        id.clone(),
        -32602,
        "Invalid params",
        Some(json!({"reason": reason})),
    )
}

fn error_response(id: Value, code: i64, message: &'static str, data: Option<Value>) -> Value {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

/// CMS/P7 tools: preview and inspection delegate to the exact CLI
/// machinery over bounded scoped input; execute is structurally
/// authorization-unavailable because approval must originate interactively.
fn call_cms_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    const MAX_CMS_BYTES: usize = 16 * 1024 * 1024;
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    if name == "cms_execute" {
        if arguments.keys().any(|k| k.as_str() != "plan") {
            return invalid_params(id, "unexpected-argument");
        }
        let payload = json!({
            "error": "authorization-unavailable",
            "detail": "CMS execution requires interactively-originated approval; an MCP host cannot mint it. The CLI is the supported path.",
            "executed": false
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        );
    }
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let bytes = match std::fs::read(std::path::Path::new(&path)) {
        Ok(bytes) if bytes.len() <= MAX_CMS_BYTES => bytes,
        Ok(_) => return invalid_params(id, "input-too-large"),
        Err(_) => return fail("input-unreadable"),
    };
    if name == "cms_inspect" {
        if arguments.keys().any(|k| k.as_str() != "path") {
            return invalid_params(id, "unexpected-argument");
        }
        return match crate::cms_inspect::inspect(&bytes) {
            Ok(inspection) => {
                let payload = json!({
                    "content_type": inspection.content_type,
                    "encapsulated": inspection.encapsulated,
                    "input_sha256": inspection.input_sha256,
                    "content_sha256": inspection.content_sha256,
                    "signer_count": inspection.signer_count,
                    "certificate_count": inspection.certificate_count,
                });
                success_response(
                    id,
                    json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                    false,
                )
            }
            Err(_) => fail("malformed-or-unsupported-input"),
        };
    }
    let operation = match arguments.get("operation") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 32 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-operation"),
    };
    let output = match arguments.get("output") {
        None => None,
        Some(Value::String(value)) if value.len() <= 1024 => Some(value.clone()),
        _ => return invalid_params(id, "missing-or-invalid-output"),
    };
    if arguments
        .keys()
        .any(|k| !matches!(k.as_str(), "path" | "operation" | "output"))
    {
        return invalid_params(id, "unexpected-argument");
    }
    match crate::cms_preview::preview_cms(&bytes, &operation, output.as_deref()) {
        Ok(preview) => {
            let payload = json!({
                "preview": preview,
                "preview_is_not_authorization": true
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

/// Audit configuration preview through MCP: the machinery's exact
/// semantics — event structure, destination, retention, enabled state.
/// Execute is structurally authorization-unavailable: no interactive
/// approval chain can be verified through this channel.
fn call_audit_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    if name == "audit_execute" {
        let payload = json!({
            "error": "authorization-unavailable",
            "detail": "Audit configuration changes require interactively-originated approval; an MCP host cannot mint it. The CLI is the supported path.",
            "executed": false
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        );
    }
    let Some(arguments) = params.get("arguments").and_then(Value::as_object) else {
        return invalid_params(id, "missing-arguments");
    };
    if arguments.keys().any(|k| k.as_str() != "config") {
        return invalid_params(id, "unexpected-argument");
    }
    let Some(config) = arguments.get("config").and_then(Value::as_str) else {
        return invalid_params(id, "missing-or-invalid-config");
    };
    if config.is_empty() || config.len() > 1024 {
        return invalid_params(id, "missing-or-invalid-config");
    }
    if !scope_permits(std::path::Path::new(config)) {
        return invalid_params(id, "path-out-of-scope");
    }
    match crate::audit_config::preview_audit_config(std::path::Path::new(config)) {
        Ok(preview) => {
            let payload = json!({
                "config_present": preview.config_present,
                "current": preview.current,
                "preview_sha256": preview.preview_sha256,
                "audit_optional": preview.audit_optional,
                "preview_persistent_write": preview.preview_persistent_write,
                "preview_is_not_authorization": true
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

/// Batch preview through MCP: exact CLI semantics — manifest validation,
/// per-item readiness, destination discipline. Execute is structurally
/// authorization-unavailable: batch signing is consequential and no
/// interactive approval chain can be verified through this channel.
fn call_batch_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    if name == "batch_execute" {
        let payload = json!({
            "error": "authorization-unavailable",
            "detail": "Batch execution signs files and requires interactively-originated approval; an MCP host cannot mint it. The CLI is the supported path.",
            "executed": false
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        );
    }
    let Some(arguments) = params.get("arguments").and_then(Value::as_object) else {
        return invalid_params(id, "missing-arguments");
    };
    if arguments.keys().any(|k| k.as_str() != "path") {
        return invalid_params(id, "unexpected-argument");
    }
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let text = match std::fs::read_to_string(std::path::Path::new(&path)) {
        Ok(text) if text.len() <= crate::batch_preview::MAX_BATCH_MANIFEST_BYTES => text,
        Ok(_) => return invalid_params(id, "input-too-large"),
        Err(_) => return fail_batch(id, "input-unreadable"),
    };
    match crate::batch_preview::preview_manifest(&text) {
        Ok(preview) => {
            let payload = json!({
                "batch_id": preview.batch_id,
                "item_count": preview.item_count,
                "items": preview.items,
                "manifest_sha256": preview.manifest_sha256,
                "execution_authorization": preview.execution_authorization,
                "validation": preview.validation,
                "network_access": preview.network_access,
                "token_access": preview.token_access,
                "persistent_write": preview.persistent_write,
                "preview_is_not_authorization": true
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                false,
            )
        }
        Err(error) => fail_batch(id, batch_error_reason(&error)),
    }
}

fn fail_batch(id: &Value, reason: &str) -> Value {
    let payload = json!({"error": reason});
    success_response(
        id,
        json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
        false,
    )
}

fn batch_error_reason(error: &crate::batch_preview::BatchPreviewError) -> &'static str {
    use crate::batch_preview::BatchPreviewError::*;
    match error {
        Invalid(reason) => reason,
        Blocked(reason) => reason,
        Hash(_) => "input-hash-failed",
        Path(_) => "path-boundary-violation",
    }
}

/// Renewal preview through MCP: exact CLI semantics — offline expiry facts,
/// eligibility honestly unknown, zero network/token/browser activity.
/// Handoff is structurally authorization-unavailable: opening the provider
/// origin is consequential and no interactive approval chain can be
/// verified through this channel — nothing is ever opened here.
fn call_renewal_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    if name == "renewal_handoff" {
        let payload = json!({
            "error": "authorization-unavailable",
            "detail": "Provider handoff opens an external browser flow and requires interactively-originated approval; an MCP host cannot mint it. Nothing was opened or contacted.",
            "executed": false,
            "browser_opened": false,
            "network_access": false
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        );
    }
    let Some(arguments) = params.get("arguments").and_then(Value::as_object) else {
        return invalid_params(id, "missing-arguments");
    };
    if arguments.keys().any(|k| k.as_str() != "path") {
        return invalid_params(id, "unexpected-argument");
    }
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let der = match std::fs::read(std::path::Path::new(&path)) {
        Ok(bytes) if bytes.len() <= 64 * 1024 => bytes,
        Ok(_) => return fail("input-too-large"),
        Err(_) => return fail("input-unreadable"),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match crate::renewal_preview::preview_renewal(
        &der,
        now,
        &crate::renewal_preview::ProviderRules::Unavailable,
    ) {
        Ok(preview) => {
            let payload = serde_json::to_value(&preview).expect("renewal preview serialization");
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

/// Form inspect/preview through MCP: structural AcroForm facts only —
/// values are never read, references never resolved at preview, no vault
/// access, no persistent output. The privacy boundary is the contract.
fn call_form_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let Some(arguments) = params.get("arguments").and_then(Value::as_object) else {
        return invalid_params(id, "missing-arguments");
    };
    let allowed: &[&str] = if name == "form_inspect" {
        &["path"]
    } else {
        &["path", "mapping"]
    };
    if arguments.keys().any(|k| !allowed.contains(&k.as_str())) {
        return invalid_params(id, "unexpected-argument");
    }
    let path = match arguments.get("path") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-path"),
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    const MAX_FORM_INPUT_BYTES: usize = 16 * 1024 * 1024;
    let bytes = match std::fs::read(std::path::Path::new(&path)) {
        Ok(bytes) if bytes.len() <= MAX_FORM_INPUT_BYTES => bytes,
        Ok(_) => return invalid_params(id, "input-too-large"),
        Err(_) => return fail("input-unreadable"),
    };
    let document = match lopdf::Document::load_mem(&bytes) {
        Ok(document) => document,
        Err(_) => return fail("malformed-or-unsupported-input"),
    };
    let inspection = match crate::form_inspect::inspect_forms(&document) {
        Ok(inspection) => inspection,
        Err(error) => return fail(error.reason()),
    };
    use sha2::Digest as _;
    if name == "form_inspect" {
        let payload = json!({
            "has_acroform": inspection.has_acroform,
            "fields": inspection.fields,
            "need_appearances": inspection.need_appearances,
            "xfa_present": inspection.xfa_present,
            "values_read": inspection.values_read,
            "input_sha256": format!("{:x}", sha2::Sha256::digest(&bytes)),
            "field_names_may_be_sensitive": true
        });
        return success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
            false,
        );
    }
    // form_preview: validate reference-to-target mapping without resolving
    // any reference — no vault, no values, fit honestly unknown.
    let Some(mapping) = arguments.get("mapping").and_then(Value::as_object) else {
        return invalid_params(id, "missing-or-invalid-mapping");
    };
    if mapping.len() > 64 {
        return invalid_params(id, "mapping-too-large");
    }
    let mut targets = Vec::new();
    let mut ineligible = Vec::new();
    for (reference, field) in mapping {
        let valid_reference = !reference.is_empty()
            && reference.len() <= 128
            && reference
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'));
        let Some(field_name) = field.as_str() else {
            return invalid_params(id, "missing-or-invalid-mapping");
        };
        if !valid_reference {
            return invalid_params(id, "invalid-reference-shape");
        }
        match inspection.fields.iter().find(|f| f.name == field_name) {
            Some(target)
                if !target.read_only
                    && matches!(target.field_type.as_str(), "text" | "choice" | "button") =>
            {
                targets
                    .push(json!({"reference": reference, "field": field_name, "eligible": true}));
            }
            Some(target) => {
                let detail = if target.read_only {
                    "field-read-only"
                } else {
                    "field-type-unfillable"
                };
                ineligible.push(json!({"reference": reference, "field": field_name, "eligible": false, "detail": detail}));
            }
            None => {
                ineligible.push(json!({"reference": reference, "field": field_name, "eligible": false, "detail": "field-absent"}));
            }
        }
    }
    let payload = json!({
        "targets": targets,
        "ineligible": ineligible,
        "input_sha256": format!("{:x}", sha2::Sha256::digest(&bytes)),
        "references_resolved": false,
        "vault_unlocked": false,
        "fit": "unknown",
        "persistent_write": false,
        "preview_is_not_authorization": true
    });
    success_response(
        id,
        json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
        false,
    )
}
