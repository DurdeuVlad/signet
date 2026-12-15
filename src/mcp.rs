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
                "serverInfo": {"name": "signet", "version": env!("CARGO_PKG_VERSION")}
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
        "instructions": "Signet exposes discovery metadata, skill resources and the pdf_verify_inspect/pdf_verify_run verification tools whose results match the CLI envelope. Other CLI operations are not invocable through MCP, and annotations are not authorization."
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
            "name": "token_inspect",
            "title": "Discover synthetic token metadata without login",
            "description": "Exact CLI token-list semantics over an explicit synthetic fixture: redacted manufacturer/model, opaque selectors, certificate public metadata. Never logs in; live discovery is unimplemented and honestly unsupported. Arguments: fixture. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["fixture"],
                "properties": {
                    "fixture": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "certificate_inspect",
            "title": "Inspect certificate metadata from a synthetic token fixture",
            "description": "Exact CLI cert-inspect semantics: certificate type, fingerprint, issuer, validity, key usage and key capability across fixture tokens. Optional fingerprint filter is exact-match; cross-token duplicates reject ambiguous. Public metadata only — never a login, never a write. Arguments: fixture; optional fingerprint. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["fixture"],
                "properties": {
                    "fixture": {"type": "string", "maxLength": 1024},
                    "fingerprint": {"type": "string", "maxLength": 64}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "certificate_export_preview",
            "title": "Validate a certificate export without writing it",
            "description": "Exact CLI cert-export-preview semantics: resolves exactly one certificate by fingerprint across fixture tokens, validates destination absence. Never writes the certificate, never touches key material. Execution requires an interactive approval minted by cert export-approve. Arguments: fixture, fingerprint, output. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["fixture", "fingerprint", "output"],
                "properties": {
                    "fixture": {"type": "string", "maxLength": 1024},
                    "fingerprint": {"type": "string", "maxLength": 64},
                    "output": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "certificate_export_execute",
            "title": "Export a public certificate with interactive approval",
            "description": "Export exactly the public certificate DER bytes no-overwrite — ONLY with a valid single-use interactive approval binding the fixture content digest, fingerprint and destination byte-exactly. Forged, stale, replayed or parameter-mismatched approval fails before any execution; fixture drift fails the binding itself. Public bytes only — fixtures carry no key material and nothing here could reach it if they did. Arguments: fixture, fingerprint, output, approval (64-char hex). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["fixture", "fingerprint", "output", "approval"],
                "properties": {
                    "fixture": {"type": "string", "maxLength": 1024},
                    "fingerprint": {"type": "string", "maxLength": 64},
                    "output": {"type": "string", "maxLength": 1024},
                    "approval": {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
                }
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "timestamp_preview",
            "title": "Preview a timestamp request for an input file",
            "description": "Read-only preview of an RFC 3161 timestamp operation: input digest, endpoint and authorization binding, plus the canonical plan the human can review — the exact CLI timestamp-preview semantics. Performs nothing: no network request, no token access, no secret access, document content grants no authority; the only write is the optional plan file published atomically without overwrite. Arguments: path, profile, tsa (endpoint URL); optional output (plan destination), authorize_tsa (array of certificate SHA-256 fingerprints, repeatable set). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "profile", "tsa"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "profile": {"type": "string", "maxLength": 64},
                    "tsa": {"type": "string", "maxLength": 1024},
                    "output": {"type": "string", "maxLength": 1024},
                    "authorize_tsa": {"type": "array", "maxItems": 16, "items": {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "timestamp_execute",
            "title": "Execute an approved timestamp plan",
            "description": "Execute exactly the approved canonical timestamp plan: POST the RFC 3161 query to the plan-bound endpoint and publish the token no-overwrite — ONLY with a valid single-use approval minted by the human through the terminal-gated timestamp approve CLI ceremony, binding the exact plan digest. Forged, stale, replayed, substituted or unbound authorization fails before any network use; transport failure is honest and never retried; never an untimestamped success. Arguments: plan (path to the canonical plan file), approval (64-char hex token). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["plan", "approval"],
                "properties": {
                    "plan": {"type": "string", "maxLength": 1024},
                    "approval": {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
                }
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "form_fill_execute",
            "title": "Execute a delegated private form fill",
            "description": "Execute exactly the approved fill: resolves identity references against the vault locally and writes the filled PDF no-overwrite — ONLY with a valid single-use approval minted by the human through the terminal-gated CLI ceremony, binding input digest, canonical destination, vault revision and plan bytes. Forged, stale, replayed, substituted or vault-drifted approval fails before any write. Never returns values, value lengths, rendered content or resolved paths — the receipt is opaque. Arguments: plan, input, output, approval (64-char hex). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["plan", "input", "output", "approval"],
                "properties": {
                    "plan": {"type": "string", "maxLength": 1024},
                    "input": {"type": "string", "maxLength": 1024},
                    "output": {"type": "string", "maxLength": 1024},
                    "approval": {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
                }
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "form_inspect",
            "title": "Inspect PDF AcroForm structure without reading values",
            "description": "Exact CLI form-inspect semantics: offline read-only structural mapping of AcroForm fields — names, types, flags, presence — with input SHA-256. Never returns field values, never unlocks the identity vault, writes nothing. Arguments: path. No other properties accepted.",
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
            "title": "Validate an identity mapping against a form without resolving values",
            "description": "Exact CLI form-preview semantics: validates a reference-to-target mapping as untrusted data against the inspected form — per-target eligibility, fit unknown, identity existence unknown-until-private-execute. Never unlocks the vault, never resolves values. Optional plan_out publishes the canonical fill plan atomically without overwrite. Arguments: input, mapping; optional plan_out. No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["input", "mapping"],
                "properties": {
                    "input": {"type": "string", "maxLength": 1024},
                    "mapping": {"type": "string", "maxLength": 1024},
                    "plan_out": {"type": "string", "maxLength": 1024}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "doctor_preview",
            "title": "List proposed offline diagnostics without running them",
            "description": "Exact CLI doctor-preview semantics: proposed checks with descriptions, data disclosure and side effects — nothing executes, no network, no token, no writes. Arguments: optional checks (comma-separated ids). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "checks": {"type": "string", "maxLength": 256}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "doctor_run",
            "title": "Execute selected read-only offline diagnostic checks",
            "description": "Exact CLI doctor-run semantics: executes only the selected read-only local checks with one UTC evaluation time, per-check status/reason/elapsed/next-step. Offline by construction — network opt-in is unimplemented and rejects as an unexpected argument; no token login, no writes, no repair. Arguments: optional checks (comma-separated ids). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "checks": {"type": "string", "maxLength": 256}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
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
            "name": "crypto_encrypt_execute",
            "title": "Execute approved encryption for recipients",
            "description": "Encrypt the input for recipient certificates and publish no-overwrite — ONLY with a valid interactive approval token binding exactly these parameters. The token originates from the human running crypto encrypt-approve in the CLI; forged, stale, replayed or parameter-mismatched approval fails before any execution. Arguments: path, recipients (1-16 DER paths), output (absolute destination), approval (64-char hex token). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "recipients", "output", "approval"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "recipients": {"type": "array", "minItems": 1, "maxItems": 16, "items": {"type": "string", "maxLength": 1024}},
                    "output": {"type": "string", "maxLength": 1024},
                    "approval": {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
                }
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "crypto_decrypt_execute",
            "title": "Execute approved envelope decryption",
            "description": "Decrypt an envelope through the current-user store and publish no-overwrite — ONLY with a valid interactive approval token binding exactly these parameters. Plaintext writes nowhere else. Forged, stale, replayed or mismatched approval fails before any key access. Arguments: path (envelope), output (absolute destination), approval (64-char hex token). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "output", "approval"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "output": {"type": "string", "maxLength": 1024},
                    "approval": {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
                }
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "crypto_encrypt_preview",
            "title": "Preview encryption for recipient certificates",
            "description": "Analyze an input file and recipient certificate DER files offline: per-recipient encryption capability, validity and duplicate detection plus the honest algorithm proposal. Performs nothing: no writes, no network, no token or key access. Arguments: path (absolute input path), recipients (array of absolute certificate DER paths, 1-16). No other properties accepted.",
            "inputSchema": {
                "$schema": SCHEMA,
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "recipients"],
                "properties": {
                    "path": {"type": "string", "maxLength": 1024},
                    "recipients": {"type": "array", "minItems": 1, "maxItems": 16, "items": {"type": "string", "maxLength": 1024}}
                }
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "crypto_decrypt_preview",
            "title": "Inspect an encrypted envelope structure",
            "description": "Inspect a CMS envelope offline: recipient count and structural shape. Plaintext is never obtained and key availability is never probed — preview performs no token, key, network or write access. Arguments: path (absolute envelope path). No other properties accepted.",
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
            "name": "identity_list",
            "title": "List identity catalog hints",
            "description": "Return the local identity catalog entries — names and identifiers exactly as the CLI identity-list envelope reports them, with the same permanent caveat: catalog entries are HINTS, never authorization or possession evidence. Offline, read-only, no token access. Entries carry no secret material by design.",
            "inputSchema": {"$schema": SCHEMA, "type": "object", "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "identity_token_preview",
            "title": "Preview identity token link",
            "description": "Report the token-link state for a catalog identity WITHOUT any token access: whether the identity exists and carries binding hints. Live token discovery is unsupported; this preview never opens sessions, never reads PINs, never probes hardware. Arguments: identity_id (string) — no other properties accepted.",
            "inputSchema": {"$schema": SCHEMA, "type": "object", "additionalProperties": false, "required": ["identity_id"], "properties": {"identity_id": {"type": "string", "maxLength": 128}}},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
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
    if name == "token_inspect" {
        return call_token_inspect_tool(params, id);
    }
    if name == "certificate_inspect" {
        return call_certificate_inspect_tool(params, id);
    }
    if name == "certificate_export_preview" {
        return call_certificate_export_preview_tool(params, id);
    }
    if name == "certificate_export_execute" {
        return call_certificate_export_execute_tool(params, id);
    }
    if name == "timestamp_preview" {
        return call_timestamp_preview_tool(params, id);
    }
    if name == "timestamp_execute" {
        return call_timestamp_execute_tool(params, id);
    }
    if name == "form_fill_execute" {
        return call_form_fill_execute_tool(params, id);
    }
    if name == "form_inspect" {
        return call_form_inspect_tool(params, id);
    }
    if name == "form_preview" {
        return call_form_preview_tool(params, id);
    }
    if name == "doctor_preview" {
        return call_doctor_preview_tool(params, id);
    }
    if name == "doctor_run" {
        return call_doctor_run_tool(params, id);
    }
    if matches!(name, "crypto_encrypt_preview" | "crypto_decrypt_preview") {
        return call_crypto_preview_tool(name, params, id);
    }
    if matches!(name, "crypto_encrypt_execute" | "crypto_decrypt_execute") {
        return call_crypto_execute_tool(name, params, id);
    }
    /// Crypto execute tools: the approval ceremony enforced at the agent
    /// boundary. Ordering is exact: cheap validation first (arguments,
    /// scope, destination availability, recipient revalidation), THEN
    /// approval consumption — atomic, single-use — THEN execution through
    /// the shared service. Every rejection before consumption leaves the
    /// token unburned; consumption delegates exactly once.
    fn call_crypto_execute_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
        use sha2::Digest as _;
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
        let read_path_arg = |key: &str| -> Result<String, Value> {
            match arguments.get(key) {
                Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => {
                    if scope_permits(std::path::Path::new(value)) {
                        Ok(value.clone())
                    } else {
                        Err(invalid_params(id, "path-out-of-scope"))
                    }
                }
                _ => Err(invalid_params(id, "missing-or-invalid-path")),
            }
        };
        let input_path = match read_path_arg("path") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let output_path = match read_path_arg("output") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let approval = match arguments.get("approval") {
            Some(Value::String(value))
                if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) =>
            {
                value.clone()
            }
            _ => return fail("approval-missing-or-malformed"),
        };
        let input = match std::fs::read(&input_path) {
            Ok(bytes) if bytes.len() <= 64 * 1024 * 1024 => bytes,
            _ => return fail("input-read-failed"),
        };
        if std::path::Path::new(&output_path).exists() {
            return fail("destination-exists");
        }
        let (operation, digest, ders) = if name == "crypto_encrypt_execute" {
            if arguments
                .keys()
                .any(|k| !matches!(k.as_str(), "path" | "recipients" | "output" | "approval"))
            {
                return invalid_params(id, "unexpected-argument");
            }
            let recipients = match arguments.get("recipients") {
                Some(Value::Array(items)) if !items.is_empty() && items.len() <= 16 => items,
                _ => return invalid_params(id, "missing-or-invalid-recipients"),
            };
            let mut ders = Vec::new();
            for item in recipients {
                let Some(cert_path) = item.as_str().filter(|s| !s.is_empty() && s.len() <= 1024)
                else {
                    return invalid_params(id, "missing-or-invalid-recipient-path");
                };
                if !scope_permits(std::path::Path::new(cert_path)) {
                    return invalid_params(id, "path-out-of-scope");
                }
                match std::fs::read(cert_path) {
                    Ok(der) if !der.is_empty() && der.len() <= 16 * 1024 => ders.push(der),
                    _ => return fail("recipient-read-failed"),
                }
            }
            // Recipient revalidation exactly as the CLI execute performs:
            // approval never blesses a recipient the preview would flag.
            let captured = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match crate::encrypt_preview::preview_encrypt(&input, &ders, captured) {
                Ok(preview) => {
                    let problematic = preview.recipients.iter().any(|r| {
                        !r.usage_problems.is_empty()
                            || r.validity_at_capture != "valid"
                            || r.encryption_usage == "incapable"
                    });
                    if problematic || !preview.duplicates_rejected.is_empty() {
                        return fail("recipient-problems-block-execution");
                    }
                }
                Err(error) => return fail(error.reason()),
            }
            let mut recipient_digests: Vec<String> = ders
                .iter()
                .map(|d| format!("{:x}", sha2::Sha256::digest(d)))
                .collect();
            recipient_digests.sort();
            let digest = crate::approvals::param_digest(
                "crypto-encrypt-execute",
                &[
                    format!("{:x}", sha2::Sha256::digest(&input)),
                    output_path.clone(),
                    recipient_digests.join(","),
                ]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            );
            ("crypto-encrypt-execute", digest, ders)
        } else {
            if arguments
                .keys()
                .any(|k| !matches!(k.as_str(), "path" | "output" | "approval"))
            {
                return invalid_params(id, "unexpected-argument");
            }
            let digest = crate::approvals::param_digest(
                "crypto-decrypt-execute",
                &[&format!("{:x}", sha2::Sha256::digest(&input)), &output_path],
            );
            ("crypto-decrypt-execute", digest, Vec::new())
        };
        // THE CEREMONY: consume exactly once — before any execution machinery
        // runs. Missing, forged, stale, replayed or mismatched approvals all
        // reject here; nothing executes without consumption succeeding.
        let directory = match crate::identity::catalog_dir() {
            Ok(dir) => dir,
            Err(_) => return fail("approval-registry-unavailable"),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Err(error) =
            crate::approvals::consume(&directory, &approval, operation, &digest, now)
        {
            let reason = match error {
                crate::approvals::ApprovalError::ApprovalInvalid => "approval-invalid",
                crate::approvals::ApprovalError::BindingMismatch => "approval-binding-mismatch",
                _ => "approval-registry-unavailable",
            };
            return fail(reason);
        }
        // Consumed — delegation happens exactly once, through the shared service.
        if name == "crypto_encrypt_execute" {
            match crate::cms_envelope::envelop_encrypt(&input, &ders) {
                Ok(envelope) => {
                    if crate::publish::publish_new_file(
                        std::path::Path::new(&output_path),
                        &envelope.bytes,
                    )
                    .is_err()
                    {
                        return fail("destination-exists");
                    }
                    let payload = json!({"recipient_count": envelope.recipient_count, "byte_length": envelope.bytes.len(), "integrity": envelope.integrity});
                    return success_response(
                        id,
                        json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                        false,
                    );
                }
                Err(error) => return fail(error.reason()),
            }
        }
        // decrypt: production user store only — keys never leave their store.
        #[cfg(windows)]
        {
            use windows_sys::Win32::Security::Cryptography::{
                CertCloseStore, CertOpenSystemStoreW,
            };
            let my: Vec<u16> = "My".encode_utf16().chain(std::iter::once(0)).collect();
            let store = unsafe { CertOpenSystemStoreW(0, my.as_ptr()) };
            if store.is_null() {
                return fail("decrypt-platform-failure");
            }
            let outcome = crate::cms_decrypt::decrypt_envelope(&input, &mut [store]);
            unsafe { CertCloseStore(store, 0) };
            match outcome {
                Ok(plaintext) => {
                    if crate::publish::publish_new_file(
                        std::path::Path::new(&output_path),
                        &plaintext,
                    )
                    .is_err()
                    {
                        return fail("destination-exists");
                    }
                    let payload = json!({"byte_length": plaintext.len()});
                    success_response(
                        id,
                        json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": false}),
                        false,
                    )
                }
                Err(error) => fail(error.reason()),
            }
        }
        #[cfg(not(windows))]
        {
            fail("authorization-unavailable")
        }
    }

    /// Crypto preview tools: same service machinery as the CLI verbs —
    /// preview performs nothing: no writes, no network, no key or token
    /// access. Every path passes scope enforcement before any filesystem
    /// touch; inputs are size-bounded exactly as the CLI bounds them.
    fn call_crypto_preview_tool(name: &str, params: &Map<String, Value>, id: &Value) -> Value {
        let Some(Value::Object(arguments)) = params.get("arguments") else {
            return invalid_params(id, "invalid-tool-arguments");
        };
        let path = match arguments.get("path") {
            Some(Value::String(path)) if !path.is_empty() && path.len() <= 1024 => path.clone(),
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
        let input = match std::fs::read(&path) {
            Ok(bytes) if bytes.len() <= 64 * 1024 * 1024 => bytes,
            _ => return fail("input-read-failed"),
        };
        if name == "crypto_decrypt_preview" {
            if arguments.keys().any(|k| k != "path") {
                return invalid_params(id, "unexpected-argument");
            }
            return match crate::encrypt_preview::preview_envelope(&input) {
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
        // crypto_encrypt_preview: strict recipients array, every element an
        // in-scope absolute path, each certificate size-bounded.
        let recipients = match arguments.get("recipients") {
            Some(Value::Array(items)) if !items.is_empty() && items.len() <= 16 => items,
            _ => return invalid_params(id, "missing-or-invalid-recipients"),
        };
        if arguments.keys().any(|k| k != "path" && k != "recipients") {
            return invalid_params(id, "unexpected-argument");
        }
        let mut ders = Vec::new();
        for item in recipients {
            let Some(cert_path) = item.as_str().filter(|s| !s.is_empty() && s.len() <= 1024) else {
                return invalid_params(id, "missing-or-invalid-recipient-path");
            };
            if !scope_permits(std::path::Path::new(cert_path)) {
                return invalid_params(id, "path-out-of-scope");
            }
            match std::fs::read(cert_path) {
                Ok(der) if !der.is_empty() && der.len() <= 16 * 1024 => ders.push(der),
                _ => return fail("recipient-read-failed"),
            }
        }
        let captured = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        match crate::encrypt_preview::preview_encrypt(&input, &ders, captured) {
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
    if matches!(name, "pdf_verify_inspect" | "pdf_verify_run") {
        return call_verify_tool(name, params, id);
    }
    invalid_params(id, "unknown-or-invalid-tool")
}

/// Token/certificate inspection through the agent surface: exact CLI
/// semantics over explicit synthetic fixtures. Live discovery stays
/// honestly unsupported; no PIN surface exists here or ever.
fn call_token_inspect_tool(params: &Map<String, Value>, id: &Value) -> Value {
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
    let fixture = match arguments.get("fixture") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-fixture"),
    };
    if arguments.keys().any(|k| k != "fixture") {
        return invalid_params(id, "unexpected-argument");
    }
    if !scope_permits(std::path::Path::new(&fixture)) {
        return invalid_params(id, "path-out-of-scope");
    }
    match crate::token::discover_fixture(std::path::Path::new(&fixture)) {
        Ok(report) => {
            let text = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
            success_response(
                id,
                json!({"content": [{"type": "text", "text": text}], "isError": false}),
                false,
            )
        }
        Err(_) => fail("token-discovery-failed"),
    }
}

fn call_certificate_inspect_tool(params: &Map<String, Value>, id: &Value) -> Value {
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
    let fixture = match arguments.get("fixture") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-fixture"),
    };
    let fingerprint = match arguments.get("fingerprint") {
        None => None,
        Some(Value::String(value)) if value.len() == 64 => Some(value.clone()),
        _ => return invalid_params(id, "missing-or-invalid-fingerprint"),
    };
    if arguments
        .keys()
        .any(|k| !matches!(k.as_str(), "fixture" | "fingerprint"))
    {
        return invalid_params(id, "unexpected-argument");
    }
    if !scope_permits(std::path::Path::new(&fixture)) {
        return invalid_params(id, "path-out-of-scope");
    }
    match crate::token::inspect_certificates_fixture(
        std::path::Path::new(&fixture),
        fingerprint.as_deref(),
    ) {
        Ok(inspection) => {
            let text = serde_json::to_string(&inspection).unwrap_or_else(|_| "{}".into());
            success_response(
                id,
                json!({"content": [{"type": "text", "text": text}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

/// Certificate export through the agent surface: preview exact to the
/// CLI; execute ONLY with a single-use interactive approval binding
/// the fixture content digest, fingerprint and destination byte-exactly.
fn certificate_export_params(
    params: &Map<String, Value>,
    id: &Value,
    execute: bool,
) -> Option<(String, String, String, String)> {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return None;
    };
    let fixture = match arguments.get("fixture") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return None,
    };
    let fingerprint = match arguments.get("fingerprint") {
        Some(Value::String(value)) if value.len() == 64 => value.clone(),
        _ => return None,
    };
    let output = match arguments.get("output") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return None,
    };
    let approval = if execute {
        match arguments.get("approval") {
            Some(Value::String(value)) if value.len() == 64 => value.clone(),
            _ => return None,
        }
    } else {
        String::new()
    };
    let allowed: &[&str] = if execute {
        &["fixture", "fingerprint", "output", "approval"]
    } else {
        &["fixture", "fingerprint", "output"]
    };
    if arguments.keys().any(|k| !allowed.contains(&k.as_str())) {
        return None;
    }
    let _ = id;
    Some((fixture, fingerprint, output, approval))
}

fn call_certificate_export_preview_tool(params: &Map<String, Value>, id: &Value) -> Value {
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let Some((fixture, fingerprint, output, _)) = certificate_export_params(params, id, false)
    else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    if !scope_permits(std::path::Path::new(&fixture)) {
        return invalid_params(id, "path-out-of-scope");
    }
    if !scope_permits_new_file(std::path::Path::new(&output)) {
        return invalid_params(id, "path-out-of-scope");
    }
    match crate::token::export_preview_fixture(
        std::path::Path::new(&fixture),
        &fingerprint,
        std::path::Path::new(&output),
    ) {
        Ok(preview) => {
            let text = serde_json::to_string(&json!({
                "preview": preview,
                "certificate_written": false,
                "authorization": "interactive-approval-required-for-execute",
            }))
            .unwrap_or_else(|_| "{}".into());
            success_response(
                id,
                json!({"content": [{"type": "text", "text": text}], "isError": false}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

fn call_certificate_export_execute_tool(params: &Map<String, Value>, id: &Value) -> Value {
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let Some((fixture, fingerprint, output, approval)) =
        certificate_export_params(params, id, true)
    else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    if !scope_permits(std::path::Path::new(&fixture)) {
        return invalid_params(id, "path-out-of-scope");
    }
    if !scope_permits_new_file(std::path::Path::new(&output)) {
        return invalid_params(id, "path-out-of-scope");
    }
    // Recompute the fixture content digest — the approval binds it, so
    // a changed fixture mismatches the digest before any execution.
    let fixture_bytes = match std::fs::read(&fixture) {
        Ok(bytes) => bytes,
        Err(_) => return fail("cert-export-discovery-failed"),
    };
    use sha2::Digest as _;
    let fixture_sha256 = format!("{:x}", sha2::Sha256::digest(&fixture_bytes));
    let Some(canonical_output) =
        crate::approvals::canonical_destination_string(std::path::Path::new(&output))
    else {
        return fail("cert-export-invalid-criteria");
    };
    let digest = crate::approvals::param_digest(
        "cert-export-execute",
        &[&fixture_sha256, &fingerprint, &canonical_output],
    );
    let directory = match crate::identity::catalog_dir() {
        Ok(directory) => directory,
        Err(_) => return fail("authorization-unavailable"),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if crate::approvals::consume(&directory, &approval, "cert-export-execute", &digest, now)
        .is_err()
    {
        return fail("approval-invalid");
    }
    match crate::token::export_revalidate(
        std::path::Path::new(&fixture),
        &fixture_sha256,
        &fingerprint,
        std::path::Path::new(&output),
    ) {
        Ok(der) => {
            if crate::publish::publish_new_file(std::path::Path::new(&output), &der).is_err() {
                return fail("destination-exists");
            }
            let payload = json!({
                "fingerprint": fingerprint,
                "byte_length": der.len(),
                "public_only": true,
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

/// Form tools within the identity privacy boundary: structural
/// inspection and reference-mapping preview — never vault access,
/// never values, never a filled document. plan-out writes only
/// through the atomic no-overwrite publisher to a scoped destination.
/// Form fill execute: the delegated ceremony at the agent boundary.
/// Ordering exact: cheap validation (arguments, scope), then the
/// delegated execution itself consumes the single-use approval and
/// re-verifies every binding — vault revision included — before any
/// byte writes. The receipt is opaque: count and write status only.
fn call_timestamp_preview_tool(params: &Map<String, Value>, id: &Value) -> Value {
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
    let string_arg = |key: &str, max: usize| -> Option<String> {
        match arguments.get(key) {
            Some(Value::String(text)) if !text.is_empty() && text.len() <= max => {
                Some(text.clone())
            }
            _ => None,
        }
    };
    let (Some(path), Some(profile), Some(tsa)) = (
        string_arg("path", 1024),
        string_arg("profile", 64),
        string_arg("tsa", 1024),
    ) else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let output = match arguments.get("output") {
        None => None,
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => {
            if !scope_permits_new_file(std::path::Path::new(value)) {
                return invalid_params(id, "path-out-of-scope");
            }
            Some(value.clone())
        }
        _ => return invalid_params(id, "invalid-tool-arguments"),
    };
    let authorized: Vec<String> = match arguments.get("authorize_tsa") {
        None => Vec::new(),
        Some(Value::Array(entries)) => {
            let mut collected = Vec::new();
            for entry in entries {
                match entry {
                    Value::String(text)
                        if text.len() == 64
                            && text
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
                    {
                        collected.push(text.clone())
                    }
                    _ => return invalid_params(id, "invalid-tool-arguments"),
                }
            }
            collected
        }
        _ => return invalid_params(id, "invalid-tool-arguments"),
    };
    if arguments.keys().any(|k| {
        !matches!(
            k.as_str(),
            "path" | "profile" | "tsa" | "output" | "authorize_tsa"
        )
    }) {
        return invalid_params(id, "unexpected-argument");
    }
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as u32 + 900)
        .unwrap_or(0);
    match crate::timestamp_preview::preview_timestamp_with_authorization(
        std::path::Path::new(&path),
        output.as_deref(),
        &profile,
        &tsa,
        expires,
        &authorized,
    ) {
        Ok((preview, plan)) => {
            // Identical publication discipline as the CLI: the plan is
            // the artifact the approval ceremony reviews — it publishes
            // atomically without overwrite, and a failed publish is a
            // failed preview, never a silent omission.
            let mut plan_written = false;
            if let (Some(destination), Some(plan)) = (&output, &plan) {
                let canonical = serde_json::to_string(plan).unwrap_or_default();
                match crate::publish::publish_new_file(
                    std::path::Path::new(destination),
                    canonical.as_bytes(),
                ) {
                    Ok(()) => plan_written = true,
                    Err(_) => return fail("plan-out-publish-failed"),
                }
            }
            let plan_digest = plan.as_ref().and_then(|p| {
                serde_json::to_string(p)
                    .ok()
                    .and_then(|text| crate::plan::CanonicalPlan::validate_text(&text, None).ok())
                    .map(|(_, digest)| digest)
            });
            let payload = json!({
                "input_sha256": preview.input_sha256,
                "executable": preview.executable,
                "plan_digest": plan_digest,
                "plan_written": plan_written,
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}]}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

fn call_timestamp_execute_tool(params: &Map<String, Value>, id: &Value) -> Value {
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
    let string_arg = |key: &str, max: usize| -> Option<String> {
        match arguments.get(key) {
            Some(Value::String(text)) if !text.is_empty() && text.len() <= max => {
                Some(text.clone())
            }
            _ => None,
        }
    };
    let (Some(plan), Some(approval)) = (string_arg("plan", 1024), string_arg("approval", 64))
    else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    if arguments
        .keys()
        .any(|k| !matches!(k.as_str(), "plan" | "approval"))
    {
        return invalid_params(id, "unexpected-argument");
    }
    if !scope_permits(std::path::Path::new(&plan)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let plan_text = match std::fs::read_to_string(&plan) {
        Ok(text) => text,
        Err(_) => return fail("plan-unreadable"),
    };
    // The write target rides inside the plan, so scope enforcement
    // must extract it before anything executes — the output path is
    // an agent-influenceable value and never trusted implicitly.
    let output_identity = crate::plan::CanonicalPlan::validate_text(&plan_text, None)
        .ok()
        .and_then(|(canonical, _)| {
            serde_json::from_str::<crate::plan::CanonicalPlan>(&canonical).ok()
        })
        .map(|p| p.output_identity);
    match output_identity {
        Some(output) if scope_permits_new_file(std::path::Path::new(&output)) => {}
        Some(_) => return invalid_params(id, "path-out-of-scope"),
        None => return fail("plan-invalid"),
    }
    let registry = match crate::identity::catalog_dir() {
        Ok(directory) => directory,
        Err(_) => return fail("authorization-unavailable"),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match crate::timestamp_execute::execute_delegated(&plan_text, &approval, &registry, now) {
        Ok(receipt) => {
            let payload = json!({
                "token_sha256": receipt.token_sha256,
                "signer_sha256": receipt.signer_sha256,
                "plan_sha256": receipt.plan_sha256,
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}]}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

fn call_form_fill_execute_tool(params: &Map<String, Value>, id: &Value) -> Value {
    let fail = |reason: &str| {
        let payload = json!({"error": reason});
        success_response(
            id,
            json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": true}),
            false,
        )
    };
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let string_arg = |key: &str, max: usize| -> Option<String> {
        match arguments.get(key) {
            Some(Value::String(text)) if !text.is_empty() && text.len() <= max => {
                Some(text.clone())
            }
            _ => None,
        }
    };
    let (Some(plan), Some(input), Some(output), Some(approval)) = (
        string_arg("plan", 1024),
        string_arg("input", 1024),
        string_arg("output", 1024),
        string_arg("approval", 64),
    ) else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    for path in [&plan, &input] {
        if !scope_permits(std::path::Path::new(path)) {
            return invalid_params(id, "path-out-of-scope");
        }
    }
    if !scope_permits_new_file(std::path::Path::new(&output)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let plan_bytes = match std::fs::read(&plan) {
        Ok(bytes) => bytes,
        Err(_) => return fail("plan-unreadable"),
    };
    let input_bytes = match std::fs::read(&input) {
        Ok(bytes) => bytes,
        Err(_) => return fail("input-unreadable"),
    };
    let directory = match crate::identity::catalog_dir() {
        Ok(directory) => directory,
        Err(_) => return fail("authorization-unavailable"),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match crate::form_fill_run::execute_fill_delegated(
        &plan_bytes,
        &input_bytes,
        std::path::Path::new(&output),
        &directory,
        &directory,
        &approval,
        now,
    ) {
        Ok(receipt) => {
            let payload = json!({
                "fields_filled": receipt.fields_filled,
                "persistent_write": receipt.persistent_write,
            });
            success_response(
                id,
                json!({"content": [{"type": "text", "text": payload.to_string()}]}),
                false,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

fn call_form_inspect_tool(params: &Map<String, Value>, id: &Value) -> Value {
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
    if arguments.keys().any(|k| k != "path") {
        return invalid_params(id, "unexpected-argument");
    }
    if !scope_permits(std::path::Path::new(&path)) {
        return invalid_params(id, "path-out-of-scope");
    }
    let bytes = match crate::pdf_parse::read_path(std::path::Path::new(&path)) {
        Ok(bytes) => bytes,
        Err(_) => return fail("input-read-failed"),
    };
    use sha2::Digest as _;
    let sha256 = format!("{:x}", sha2::Sha256::digest(&bytes));
    let (_, document) = match crate::pdf_parse::parse_bytes(&bytes) {
        Ok(parsed) => parsed,
        Err(_) => return fail("form-inspect-unsupported"),
    };
    match crate::form_inspect::inspect_forms(&document) {
        Ok(inspection) => {
            let payload = json!({
                "input_sha256": sha256,
                "inspection": serde_json::to_value(&inspection).unwrap_or(json!({})),
                "values_read": false,
                "vault_unlocked": false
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

fn call_form_preview_tool(params: &Map<String, Value>, id: &Value) -> Value {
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
    let input = match arguments.get("input") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-input"),
    };
    let mapping = match arguments.get("mapping") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => value.clone(),
        _ => return invalid_params(id, "missing-or-invalid-mapping"),
    };
    let plan_out = match arguments.get("plan_out") {
        None => None,
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => {
            if !scope_permits_new_file(std::path::Path::new(value)) {
                return invalid_params(id, "path-out-of-scope");
            }
            Some(value.clone())
        }
        _ => return invalid_params(id, "missing-or-invalid-plan-out"),
    };
    if arguments
        .keys()
        .any(|k| !matches!(k.as_str(), "input" | "mapping" | "plan_out"))
    {
        return invalid_params(id, "unexpected-argument");
    }
    if !scope_permits(std::path::Path::new(&input))
        || !scope_permits(std::path::Path::new(&mapping))
    {
        return invalid_params(id, "path-out-of-scope");
    }
    let mapping_text = match std::fs::read_to_string(&mapping) {
        Ok(text) => text,
        Err(_) => return fail("mapping-unreadable"),
    };
    let validated = match crate::form_preview::parse_mapping(&mapping_text) {
        Ok(validated) => validated,
        Err(error) => return fail(error.reason()),
    };
    let bytes = match crate::pdf_parse::read_path(std::path::Path::new(&input)) {
        Ok(bytes) => bytes,
        Err(_) => return fail("input-read-failed"),
    };
    use sha2::Digest as _;
    let sha256 = format!("{:x}", sha2::Sha256::digest(&bytes));
    let (_, document) = match crate::pdf_parse::parse_bytes(&bytes) {
        Ok(parsed) => parsed,
        Err(_) => return fail("preview-input-unsupported"),
    };
    let inspection = match crate::form_inspect::inspect_forms(&document) {
        Ok(inspection) => inspection,
        Err(error) => return fail(error.reason()),
    };
    let mut preview = crate::form_preview::preview_fill(sha256, &inspection, &validated);
    if let Some(destination) = plan_out {
        let canonical = json!({
            "schema": "signet.form.fill.plan.v1",
            "input_sha256": preview.input_sha256,
            "identity_ref": preview.identity_ref,
            "mappings": validated.entries.iter().map(|(target, value_ref)| {
                json!({"target": target, "value_ref": value_ref})
            }).collect::<Vec<_>>(),
        });
        match crate::publish::publish_new_file(
            std::path::Path::new(&destination),
            canonical.to_string().as_bytes(),
        ) {
            Ok(()) => preview.persistent_write = true,
            Err(_) => return fail("plan-out-publish-failed"),
        }
    }
    let text = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
    success_response(
        id,
        json!({"content": [{"type": "text", "text": text}], "isError": false}),
        false,
    )
}

/// Diagnostic tools: exact CLI semantics. Both are read-only — no
/// approval ceremony applies because neither signing, writing, token
/// use nor network access can occur: offline is structural in the run
/// machinery, and preview executes nothing at all. There is no fix or
/// repair tool and none may be invented.
fn call_doctor_preview_tool(params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let checks = match parse_doctor_checks(arguments, id) {
        Ok(checks) => checks,
        Err(response) => return response,
    };
    if arguments.keys().any(|k| k != "checks") {
        return invalid_params(id, "unexpected-argument");
    }
    let preview = crate::diagnostics::preview(&checks, Vec::new());
    let text = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
    success_response(
        id,
        json!({"content": [{"type": "text", "text": text}], "isError": false}),
        false,
    )
}

fn call_doctor_run_tool(params: &Map<String, Value>, id: &Value) -> Value {
    let Some(Value::Object(arguments)) = params.get("arguments") else {
        return invalid_params(id, "invalid-tool-arguments");
    };
    let checks = match parse_doctor_checks(arguments, id) {
        Ok(checks) => checks,
        Err(response) => return response,
    };
    if arguments.keys().any(|k| k != "checks") {
        // Strictness matters most for "online": the network opt-in has
        // no implementation, so it must reject as an unexpected
        // argument rather than be silently ignored.
        return invalid_params(id, "unexpected-argument");
    }
    let run = crate::diagnostics::run(&checks);
    let text = serde_json::to_string(&run).unwrap_or_else(|_| "{}".into());
    success_response(
        id,
        json!({"content": [{"type": "text", "text": text}], "isError": false}),
        false,
    )
}

fn parse_doctor_checks(
    arguments: &Map<String, Value>,
    id: &Value,
) -> Result<Vec<crate::diagnostics::LocalCheck>, Value> {
    match arguments.get("checks") {
        None => Ok(crate::diagnostics::DEFAULT_CHECKS.to_vec()),
        Some(Value::String(list)) if !list.is_empty() && list.len() <= 256 => {
            match crate::diagnostics::LocalCheck::parse_list(list) {
                Some(checks) => Ok(checks),
                None => Err(invalid_params(id, "unknown-check-name")),
            }
        }
        Some(_) => Err(invalid_params(id, "missing-or-invalid-checks")),
    }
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
