use std::io::{BufRead, Write};

use serde_json::{Map, Value, json};

pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const MAX_MCP_MESSAGE_BYTES: usize = 1024 * 1024;
const META_PROTOCOL: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";
const TOOL_NAME: &str = "signet_describe_contracts";
const SCHEMA: &str = "https://json-schema.org/draft/2020-12/schema";
const SUMMARY: &str = "Signet MCP 2026-07-28 exposes static discovery only. CLI-only operations are inspect-path, file-hash, pdf-parse-check, pdf-inspect, document-preview, pdf-verify-integrity, pdf-sign-preview, batch-preview, token-list, identity-list, identity-setup, doctor-preview, and plan-validate; token-list is fixture-backed test discovery, not live token access. Publish and batch-journal primitives remain internal library components. Signing, full trust verification, visual signature rendering, plan execution, audit, live token, credential, network probing, and document-content disclosure are not implemented.";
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

pub fn serve_stdio(
    input: &mut impl BufRead,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> u8 {
    loop {
        match read_frame(input) {
            Frame::End => return 0,
            Frame::IoError => return fatal(diagnostics),
            Frame::Invalid(reason) => return framing_error(output, diagnostics, reason),
            Frame::Message(bytes) => {
                if let Some(response) = handle_message(&bytes)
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

fn handle_message(bytes: &[u8]) -> Option<Value> {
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
        return Some(error_response(
            id,
            -32601,
            "Method not found",
            Some(json!({
                "reason": "legacy-initialize-unsupported",
                "supportedVersions": [MCP_PROTOCOL_VERSION]
            })),
        ));
    }
    let Some(params) = object.get("params").and_then(Value::as_object) else {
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
        "tools/list" => success_response(id, json!({"tools": [tool_definition()]}), true),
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
        "instructions": "Signet exposes static discovery metadata and skill resources only. Cataloged CLI operations are not invocable through MCP in this build, and annotations are not authorization."
    })
}

fn tool_definition() -> Value {
    json!({
        "name": TOOL_NAME,
        "title": "Describe Signet contracts",
        "description": "Return static compiled-in discovery metadata. Strictly accepts an empty object; output is a plain-text summary of implemented methods, CLI-only operations, side effects, and limitations. The call is offline, read-only, within the 1 MiB transport message limit, and performs no token, network, credential, document-content, or filesystem access.",
        "inputSchema": {"$schema": SCHEMA, "type": "object", "additionalProperties": false},
        "annotations": {"readOnlyHint": true, "openWorldHint": false}
    })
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
    if params.get("name").and_then(Value::as_str) != Some(TOOL_NAME) {
        return invalid_params(id, "unknown-or-invalid-tool");
    }
    let valid_arguments = match params.get("arguments") {
        None => true,
        Some(Value::Object(arguments)) => arguments.is_empty(),
        _ => false,
    };
    if !valid_arguments {
        return invalid_params(id, "invalid-tool-arguments");
    }
    success_response(
        id,
        json!({"content": [{"type": "text", "text": SUMMARY}], "isError": false}),
        false,
    )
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
