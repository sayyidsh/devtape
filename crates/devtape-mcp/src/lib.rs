#![forbid(unsafe_code)]

//! Read-only JSON-RPC 2.0 MCP server (for `.tape` archives and live SQLite WAL stores)
//! and `ext.mcp.v1` stdio proxy capture.

use devtape_scrub::{CustomRule, ScrubConfig, ScrubConfigError, Scrubber};
use dtp_codec::{
    sanitize_ansi_for_replay, AnsiReplaySanitizer, CoreEvent, HlcTimestamp, StreamChannel,
    TapeArchive,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, Write};
use std::time::Instant;

/// Maximum serialized JSON payload bytes retained per captured MCP field before truncation.
pub const MAX_MCP_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSessionInfo {
    pub session_id: String,
    pub status: String,
    pub command: String,
    pub started_at_ms: u64,
    pub elapsed_ms: u64,
    pub event_count: u64,
    pub redacted_count: u64,
}

/// Read-only provider backing MCP inspection tools (either a static `.tape` or a live SQLite WAL store).
pub trait McpBackend {
    fn list_sessions(&self) -> Result<Vec<McpSessionInfo>, String>;
    fn load_session(&self, session_id: Option<&str>) -> Result<(TapeArchive, String), String>;
}

fn static_session_info(archive: &TapeArchive) -> McpSessionInfo {
    let started_at_ms = archive
        .events
        .first()
        .map(|e| e.hlc.physical_ms)
        .unwrap_or(0);
    let elapsed_ms = archive
        .events
        .iter()
        .rev()
        .find_map(|e| match &e.event {
            CoreEvent::SessionEnd { duration_ms, .. } | CoreEvent::SpanEnd { duration_ms, .. } => {
                Some(*duration_ms)
            }
            _ => None,
        })
        .unwrap_or_else(|| {
            archive
                .events
                .last()
                .map(|e| e.hlc.physical_ms.saturating_sub(started_at_ms))
                .unwrap_or(0)
        });
    let command = archive
        .events
        .iter()
        .find_map(|e| match &e.event {
            CoreEvent::SpanStart { label, .. } => Some(sanitize_ansi_for_replay(label)),
            _ => None,
        })
        .unwrap_or_default();
    McpSessionInfo {
        session_id: archive.manifest.session_id.clone(),
        status: "completed".into(),
        command,
        started_at_ms,
        elapsed_ms,
        event_count: archive.events.len() as u64,
        redacted_count: archive.manifest.redaction.redacted_count,
    }
}

impl McpBackend for TapeArchive {
    fn list_sessions(&self) -> Result<Vec<McpSessionInfo>, String> {
        Ok(vec![static_session_info(self)])
    }

    fn load_session(&self, session_id: Option<&str>) -> Result<(TapeArchive, String), String> {
        if let Some(wanted) = session_id {
            if wanted != self.manifest.session_id {
                return Err(format!("session not found: {wanted}"));
            }
        }
        Ok((self.clone(), "completed".into()))
    }
}

impl McpBackend for &TapeArchive {
    fn list_sessions(&self) -> Result<Vec<McpSessionInfo>, String> {
        (*self).list_sessions()
    }

    fn load_session(&self, session_id: Option<&str>) -> Result<(TapeArchive, String), String> {
        (*self).load_session(session_id)
    }
}

/// Reads one MCP JSON-RPC message from `input`, supporting both `Content-Length` framing and
/// newline-delimited JSON-RPC. Returns `(raw_wire_bytes, json_body_bytes)`, or `Ok(None)` at EOF.
pub fn read_mcp_wire_message<R: BufRead>(input: &mut R) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    loop {
        let mut line = String::new();
        let n = input.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        if line.trim().is_empty() {
            continue;
        }
        if line.to_ascii_lowercase().starts_with("content-length:") {
            let mut raw = Vec::from(line.as_bytes());
            let len: usize = line
                .split_once(':')
                .and_then(|(_, x)| x.trim().parse().ok())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
                })?;
            if len > MAX_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "message too large",
                ));
            }
            loop {
                line.clear();
                if input.read_line(&mut line)? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                raw.extend_from_slice(line.as_bytes());
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0u8; len];
            input.read_exact(&mut body)?;
            raw.extend_from_slice(&body);
            return Ok(Some((raw, body)));
        }
        if line.len() > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message too large",
            ));
        }
        let raw = line.into_bytes();
        let body = raw.clone();
        return Ok(Some((raw, body)));
    }
}

/// Serve one verified archive over MCP stdio. Both line and Content-Length framing are accepted.
pub fn serve<R: BufRead, W: Write>(archive: &TapeArchive, input: R, output: W) -> io::Result<()> {
    serve_backend(&archive, input, output)
}

/// Serve any `McpBackend` (such as a live SQLite WAL store) over MCP stdio.
pub fn serve_backend<B: McpBackend, R: BufRead, W: Write>(
    backend: &B,
    mut input: R,
    mut output: W,
) -> io::Result<()> {
    while let Some((raw, bytes)) = read_mcp_wire_message(&mut input)? {
        let framed = raw
            .get(..15)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"content-length:"));
        let request: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => {
                write_response(
                    &mut output,
                    &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
                    framed,
                )?;
                continue;
            }
        };
        if let Some(response) = handle_backend(backend, &request) {
            write_response(&mut output, &response, framed)?;
        }
    }
    Ok(())
}

fn write_response<W: Write>(out: &mut W, value: &Value, framed: bool) -> io::Result<()> {
    let data = serde_json::to_vec(value)?;
    if framed {
        write!(out, "Content-Length: {}\r\n\r\n", data.len())?;
    }
    out.write_all(&data)?;
    if !framed {
        out.write_all(b"\n")?;
    }
    out.flush()
}

fn tools() -> Value {
    json!([
        {
            "name": "sessions_list",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "description": "List active, stale, and completed sessions available for inspection",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "tape_summary",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "description": "Summarize a recorded or active live session",
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "string"}}
            }
        },
        {
            "name": "tape_get_failures",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "description": "Read failed spans and dropped data",
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "string"}}
            }
        },
        {
            "name": "tape_get_diff",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "description": "Read snapshots and Git metadata",
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "string"}}
            }
        },
        {
            "name": "tape_get_http",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "description": "Read scrubbed HTTP/HTTPS exchanges (ext.http.v1)",
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "string"}}
            }
        },
        {
            "name": "tape_get_mcp",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "description": "Read scrubbed MCP JSON-RPC exchanges (ext.mcp.v1)",
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "string"}}
            }
        },
        {
            "name": "tape_search_logs",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "description": "Search sanitized recorded streams",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string"},
                    "query": {"type": "string"},
                    "channel": {"type": "string", "enum": ["stdin", "stdout", "stderr"]},
                    "case_sensitive": {"type": "boolean"},
                    "limit": {"type": "integer", "minimum": 0}
                },
                "required": ["query"]
            }
        },
        {
            "name": "tape_get_spans",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "description": "Return the causal span tree, durations, exit codes, and OpenTelemetry span attributes",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string"},
                    "failed_only": {"type": "boolean"}
                }
            }
        }
    ])
}

/// Dispatch a JSON-RPC request against a single archive. Notifications never receive a response.
pub fn handle(archive: &TapeArchive, req: &Value) -> Option<Value> {
    handle_backend(&archive, req)
}

/// Dispatch a JSON-RPC request against a dynamic or static `McpBackend`.
pub fn handle_backend<B: McpBackend>(backend: &B, req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let error = |code, message: &str| json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}});
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(error(-32600, "Invalid Request"));
    }
    let result = match req.get("method").and_then(Value::as_str) {
        Some("initialize") => {
            json!({
                "protocolVersion": req.pointer("/params/protocolVersion").and_then(Value::as_str).unwrap_or("2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "devtape-mcp", "version": env!("CARGO_PKG_VERSION")}
            })
        }
        Some("tools/list") => json!({"tools": tools()}),
        Some("tools/call") => {
            let name = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_backend(backend, name, &args) {
                Ok(data) => {
                    json!({"content": [{"type": "text", "text": data.to_string()}], "isError": false})
                }
                Err(message) => return Some(error(-32602, &message)),
            }
        }
        _ => return Some(error(-32601, "Method not found")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn sanitize_json_strings(value: &mut Value) {
    match value {
        Value::String(s) => *s = sanitize_ansi_for_replay(s),
        Value::Array(items) => {
            for item in items {
                sanitize_json_strings(item);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                sanitize_json_strings(val);
            }
        }
        _ => {}
    }
}

fn sanitize_archive_events(archive: &mut TapeArchive) {
    let mut sanitizers: BTreeMap<(String, u8), AnsiReplaySanitizer> = BTreeMap::new();
    for env in &mut archive.events {
        match &mut env.event {
            CoreEvent::StreamChunk { channel, data } => {
                let ch_idx = match channel {
                    StreamChannel::Stdin => 0,
                    StreamChannel::Stdout => 1,
                    StreamChannel::Stderr => 2,
                };
                let sanitizer = sanitizers.entry((env.span_id.clone(), ch_idx)).or_default();
                *data = sanitizer.push_chunk(data);
            }
            CoreEvent::SpanStart { label, .. } => {
                *label = sanitize_ansi_for_replay(label);
            }
            CoreEvent::Extension { payload, .. } => sanitize_json_strings(payload),
            _ => {}
        }
    }
}

#[derive(Default)]
struct SpanAccum {
    parent_span_id: Option<String>,
    kind: String,
    label: String,
    start_seq: Option<u64>,
    end_seq: Option<u64>,
    started_at_ms: Option<u64>,
    duration_ms: Option<u64>,
    exit_code: Option<i32>,
    otel_attributes: serde_json::Map<String, Value>,
    child_span_ids: Vec<String>,
}

fn normalize_parent_span_id(parent: &Option<String>) -> Option<String> {
    parent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn build_spans_response(a: &TapeArchive, args: &Value) -> Result<Value, &'static str> {
    let failed_only = match args.get("failed_only") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or("invalid failed_only")?,
    };

    let mut order: Vec<String> = Vec::new();
    let mut spans_map: BTreeMap<String, SpanAccum> = BTreeMap::new();

    for env in &a.events {
        match &env.event {
            CoreEvent::SpanStart { kind, label } => {
                if !spans_map.contains_key(&env.span_id) {
                    order.push(env.span_id.clone());
                }
                let entry = spans_map.entry(env.span_id.clone()).or_default();
                if entry.parent_span_id.is_none() {
                    entry.parent_span_id = normalize_parent_span_id(&env.parent_span_id);
                }
                entry.kind = kind.clone();
                entry.label = label.clone();
                if entry.start_seq.is_none_or(|prev| env.seq < prev) {
                    entry.start_seq = Some(env.seq);
                    entry.started_at_ms = Some(env.hlc.physical_ms);
                }
            }
            CoreEvent::SpanEnd {
                exit_code,
                duration_ms,
            } => {
                if !spans_map.contains_key(&env.span_id) {
                    order.push(env.span_id.clone());
                }
                let entry = spans_map.entry(env.span_id.clone()).or_default();
                if entry.parent_span_id.is_none() {
                    entry.parent_span_id = normalize_parent_span_id(&env.parent_span_id);
                }
                entry.end_seq = Some(env.seq);
                entry.exit_code = Some(*exit_code);
                entry.duration_ms = Some(*duration_ms);
            }
            CoreEvent::Extension {
                extension_id,
                event_name,
                payload,
            } if extension_id == "ext.otel.v1" && event_name == "span_attributes" => {
                if !spans_map.contains_key(&env.span_id) {
                    order.push(env.span_id.clone());
                }
                let entry = spans_map.entry(env.span_id.clone()).or_default();
                if entry.parent_span_id.is_none() {
                    entry.parent_span_id = normalize_parent_span_id(&env.parent_span_id);
                }
                if entry.kind.is_empty() {
                    entry.kind = "otel_span".into();
                }
                if entry.label.is_empty() {
                    entry.label = payload
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                }
                if entry.start_seq.is_none() {
                    entry.start_seq = Some(env.seq);
                    entry.started_at_ms = Some(env.hlc.physical_ms);
                }
                if let Some(attrs) = payload.get("attributes").and_then(Value::as_object) {
                    for (k, v) in attrs {
                        entry.otel_attributes.insert(k.clone(), v.clone());
                    }
                }
            }
            _ => {}
        }
    }

    let parent_links: Vec<(String, String)> = order
        .iter()
        .filter_map(|span_id| {
            let pid = spans_map.get(span_id)?.parent_span_id.as_ref()?;
            if pid != span_id && spans_map.contains_key(pid) {
                Some((pid.clone(), span_id.clone()))
            } else {
                None
            }
        })
        .collect();
    for (parent_id, child_id) in parent_links {
        if let Some(parent) = spans_map.get_mut(&parent_id) {
            parent.child_span_ids.push(child_id);
        }
    }

    let compute_depth = |start_id: &str| -> usize {
        let mut depth = 0usize;
        let mut visited: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        visited.insert(start_id);
        let mut cur = spans_map
            .get(start_id)
            .and_then(|s| s.parent_span_id.as_deref());
        while let Some(pid) = cur {
            let Some(parent) = spans_map.get(pid) else {
                break;
            };
            if !visited.insert(pid) {
                break;
            }
            depth += 1;
            cur = parent.parent_span_id.as_deref();
        }
        depth
    };

    let mut ordered_ids: Vec<String> = Vec::with_capacity(order.len());
    let mut emitted: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    fn visit_dfs(
        span_id: &str,
        spans_map: &BTreeMap<String, SpanAccum>,
        emitted: &mut std::collections::BTreeSet<String>,
        ordered_ids: &mut Vec<String>,
    ) {
        if !emitted.insert(span_id.to_owned()) {
            return;
        }
        ordered_ids.push(span_id.to_owned());
        if let Some(node) = spans_map.get(span_id) {
            for child_id in &node.child_span_ids {
                visit_dfs(child_id, spans_map, emitted, ordered_ids);
            }
        }
    }

    for span_id in &order {
        let is_root = spans_map
            .get(span_id)
            .and_then(|s| s.parent_span_id.as_ref())
            .is_none_or(|pid| pid == span_id || !spans_map.contains_key(pid));
        if is_root {
            visit_dfs(span_id, &spans_map, &mut emitted, &mut ordered_ids);
        }
    }
    for span_id in &order {
        visit_dfs(span_id, &spans_map, &mut emitted, &mut ordered_ids);
    }

    let mut out = Vec::new();
    for span_id in ordered_ids {
        let Some(node) = spans_map.get(&span_id) else {
            continue;
        };
        if failed_only && node.exit_code.is_none_or(|c| c == 0) {
            continue;
        }
        let depth = compute_depth(&span_id);
        let status = match node.exit_code {
            Some(0) => "ok",
            Some(_) => "error",
            None => "in_progress",
        };
        out.push(json!({
            "span_id": span_id,
            "parent_span_id": node.parent_span_id,
            "depth": depth,
            "kind": node.kind,
            "label": node.label,
            "status": status,
            "exit_code": node.exit_code,
            "start_seq": node.start_seq,
            "end_seq": node.end_seq,
            "started_at_ms": node.started_at_ms,
            "duration_ms": node.duration_ms,
            "otel_attributes": Value::Object(node.otel_attributes.clone()),
            "child_span_ids": node.child_span_ids,
        }));
    }

    Ok(json!({ "spans": out }))
}

/// Execute a read-only tool against an already decoded archive.
pub fn call(a: &TapeArchive, name: &str, args: &Value) -> Result<Value, &'static str> {
    call_with_status(a, "completed", name, args)
}

/// Execute a read-only tool against any `McpBackend`.
pub fn call_backend<B: McpBackend>(backend: &B, name: &str, args: &Value) -> Result<Value, String> {
    if name == "sessions_list" {
        let sessions = backend.list_sessions()?;
        return Ok(json!({ "sessions": sessions }));
    }
    let session_id = match args.get("session_id") {
        Some(Value::Null) | None => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| "session_id must be a string".to_string())?,
        ),
    };
    let (archive, status) = backend.load_session(session_id)?;
    call_with_status(&archive, &status, name, args).map_err(str::to_string)
}

fn call_with_status(
    raw_archive: &TapeArchive,
    status: &str,
    name: &str,
    args: &Value,
) -> Result<Value, &'static str> {
    let original_integrity = raw_archive.integrity_blake3.clone();
    let mut a = raw_archive.clone();
    sanitize_archive_events(&mut a);

    match name {
        "sessions_list" => {
            let mut info = static_session_info(&a);
            info.status = status.to_string();
            Ok(json!({ "sessions": [info] }))
        }
        "tape_summary" => {
            let mut v = serde_json::to_value(&a.manifest).map_err(|_| "invalid manifest")?;
            let m = v.as_object_mut().ok_or("invalid manifest")?;
            m.insert("status".into(), json!(status));
            m.insert("total_events".into(), json!(a.events.len()));
            m.insert(
                "span_count".into(),
                json!(a
                    .events
                    .iter()
                    .filter(|e| matches!(e.event, CoreEvent::SpanStart { .. }))
                    .count()),
            );
            m.insert(
                "failed_span_count".into(),
                json!(a
                    .events
                    .iter()
                    .filter(
                        |e| matches!(e.event, CoreEvent::SpanEnd { exit_code, .. } if exit_code != 0)
                    )
                    .count()),
            );
            m.insert(
                "drop_marker_count".into(),
                json!(a
                    .events
                    .iter()
                    .filter(|e| matches!(e.event, CoreEvent::DropMarker { .. }))
                    .count()),
            );
            m.insert(
                "bytes_dropped".into(),
                json!(a
                    .events
                    .iter()
                    .map(
                        |e| if let CoreEvent::DropMarker { bytes_dropped, .. } = e.event {
                            bytes_dropped
                        } else {
                            0
                        }
                    )
                    .sum::<u64>()),
            );
            m.insert(
                "snapshot_count".into(),
                json!(a
                    .events
                    .iter()
                    .filter(|e| matches!(e.event, CoreEvent::StateSnapshot { .. }))
                    .count()),
            );
            m.insert(
                "http_event_count".into(),
                json!(a
                    .events
                    .iter()
                    .filter(|e| matches!(
                        &e.event,
                        CoreEvent::Extension { extension_id, .. } if extension_id == "ext.http.v1"
                    ))
                    .count()),
            );
            m.insert(
                "mcp_event_count".into(),
                json!(a
                    .events
                    .iter()
                    .filter(|e| matches!(
                        &e.event,
                        CoreEvent::Extension { extension_id, .. } if extension_id == "ext.mcp.v1"
                    ))
                    .count()),
            );
            m.insert("integrity_blake3".into(), json!(original_integrity));
            Ok(v)
        }
        "tape_get_failures" => {
            let failures: Vec<_> = a
                .events
                .iter()
                .filter_map(|end| {
                    let CoreEvent::SpanEnd {
                        exit_code,
                        duration_ms,
                    } = &end.event
                    else {
                        return None;
                    };
                    if *exit_code == 0 {
                        return None;
                    }
                    let start = a.events.iter().find(|e| {
                        e.span_id == end.span_id && matches!(e.event, CoreEvent::SpanStart { .. })
                    });
                    let (kind, label) = start
                        .and_then(|e| {
                            if let CoreEvent::SpanStart { kind, label } = &e.event {
                                Some((kind.as_str(), label.as_str()))
                            } else {
                                None
                            }
                        })
                        .unwrap_or(("", ""));
                    let stream = |wanted| {
                        a.events
                            .iter()
                            .filter_map(|e| match &e.event {
                                CoreEvent::StreamChunk { channel, data }
                                    if e.span_id == end.span_id && *channel == wanted =>
                                {
                                    Some(data.as_str())
                                }
                                _ => None,
                            })
                            .collect::<String>()
                    };
                    Some(json!({
                        "span_id": end.span_id,
                        "parent_span_id": end.parent_span_id,
                        "kind": kind,
                        "label": label,
                        "exit_code": exit_code,
                        "duration_ms": duration_ms,
                        "stdout": stream(StreamChannel::Stdout),
                        "stderr": stream(StreamChannel::Stderr)
                    }))
                })
                .collect();
            let drops: Vec<_> = a
                .events
                .iter()
                .filter_map(|e| {
                    if let CoreEvent::DropMarker {
                        bytes_dropped,
                        reason,
                    } = &e.event
                    {
                        Some(json!({"bytes_dropped": bytes_dropped, "reason": reason}))
                    } else {
                        None
                    }
                })
                .collect();
            Ok(json!({"failures": failures, "drop_markers": drops}))
        }
        "tape_get_diff" => {
            let snapshots: Vec<_> = a
                .events
                .iter()
                .filter_map(|e| {
                    if let CoreEvent::StateSnapshot {
                        tree_blake3,
                        changed_files,
                    } = &e.event
                    {
                        Some(json!({"tree_blake3": tree_blake3, "changed_files": changed_files}))
                    } else {
                        None
                    }
                })
                .collect();
            let git: Vec<_> = a
                .events
                .iter()
                .filter_map(|e| {
                    if let CoreEvent::Extension {
                        extension_id,
                        event_name,
                        payload,
                    } = &e.event
                    {
                        if extension_id == "ext.git.v1" {
                            return Some(json!({"event_name": event_name, "payload": payload}));
                        }
                        None
                    } else {
                        None
                    }
                })
                .collect();
            Ok(json!({"snapshots": snapshots, "git": git}))
        }
        "tape_get_http" => {
            let http: Vec<_> = a
                .events
                .iter()
                .filter_map(|e| {
                    if let CoreEvent::Extension {
                        extension_id,
                        event_name,
                        payload,
                    } = &e.event
                    {
                        if extension_id == "ext.http.v1" {
                            return Some(json!({
                                "seq": e.seq,
                                "event_name": event_name,
                                "payload": payload
                            }));
                        }
                    }
                    None
                })
                .collect();
            Ok(json!({ "http": http }))
        }
        "tape_get_mcp" => {
            let mcp: Vec<_> = a
                .events
                .iter()
                .filter_map(|e| {
                    if let CoreEvent::Extension {
                        extension_id,
                        event_name,
                        payload,
                    } = &e.event
                    {
                        if extension_id == "ext.mcp.v1" {
                            return Some(json!({
                                "seq": e.seq,
                                "event_name": event_name,
                                "payload": payload
                            }));
                        }
                    }
                    None
                })
                .collect();
            Ok(json!({ "mcp": mcp }))
        }
        "tape_search_logs" => {
            let q = args
                .get("query")
                .and_then(Value::as_str)
                .ok_or("query must be a string")?;
            let channel = args
                .get("channel")
                .map(|x| x.as_str().ok_or("invalid channel"))
                .transpose()?;
            if channel.is_some_and(|x| !["stdin", "stdout", "stderr"].contains(&x)) {
                return Err("invalid channel");
            }
            let sensitive = args
                .get("case_sensitive")
                .map(|v| v.as_bool().ok_or("invalid case_sensitive"))
                .transpose()?
                .unwrap_or(false);
            let limit = args
                .get("limit")
                .map(|v| v.as_u64().ok_or("invalid limit"))
                .transpose()?
                .unwrap_or(100)
                .min(10_000) as usize;
            let needle = if sensitive {
                q.to_string()
            } else {
                q.to_lowercase()
            };
            let chunks: Vec<_> = a
                .events
                .iter()
                .filter_map(|e| {
                    if let CoreEvent::StreamChunk { channel: ch, data } = &e.event {
                        if data.is_empty() {
                            return None;
                        }
                        let ch = match ch {
                            StreamChannel::Stdin => "stdin",
                            StreamChannel::Stdout => "stdout",
                            StreamChannel::Stderr => "stderr",
                        };
                        let haystack = if sensitive {
                            data.clone()
                        } else {
                            data.to_lowercase()
                        };
                        if (channel.is_none() || channel == Some(ch)) && haystack.contains(&needle)
                        {
                            Some(json!({"seq": e.seq, "span_id": e.span_id, "channel": ch, "data": data}))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .take(limit)
                .collect();
            Ok(json!({"matches": chunks}))
        }
        "tape_get_spans" => build_spans_response(&a, args),
        _ => Err("unknown tool"),
    }
}

/// Scrubbed `ext.mcp.v1` trace line persisted by `devtape mcp-proxy` and merged by `devtape record --mcp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTraceRecord {
    pub hlc: HlcTimestamp,
    pub redacted_count: u64,
    pub event: CoreEvent,
}

struct PendingMcpCall {
    started_at: Instant,
    method: String,
    tool_name: Option<String>,
    params: Value,
    params_truncated: bool,
    redacted_before: u64,
}

/// Stateful JSON-RPC 2.0 observer that correlates MCP requests and responses, measures latency,
/// scrubs secrets, and emits normative `ext.mcp.v1` trace records.
pub struct McpProxySession {
    server_name: String,
    clock: HlcTimestamp,
    scrubber: Scrubber,
    pending: HashMap<String, PendingMcpCall>,
}

fn scrub_and_bound_json(raw: &Value, scrubber: &mut Scrubber) -> (Value, bool) {
    let mut v = raw.clone();
    scrub_json_value(&mut v, scrubber);
    let encoded = serde_json::to_string(&v).unwrap_or_default();
    if encoded.len() <= MAX_MCP_PAYLOAD_BYTES {
        return (v, false);
    }
    let mut cut = MAX_MCP_PAYLOAD_BYTES;
    while !encoded.is_char_boundary(cut) {
        cut -= 1;
    }
    (
        json!({
            "truncated": true,
            "preview": &encoded[..cut],
            "original_bytes": encoded.len()
        }),
        true,
    )
}

fn scrub_json_value(v: &mut Value, scrubber: &mut Scrubber) {
    match v {
        Value::String(s) => {
            *s = sanitize_ansi_for_replay(&scrubber.scrub_str(s));
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_json_value(item, scrubber);
            }
        }
        Value::Object(map) => {
            let entries = std::mem::take(map);
            for (k, mut val) in entries {
                scrub_json_value(&mut val, scrubber);
                let scrubbed_key = sanitize_ansi_for_replay(&scrubber.scrub_str(&k));
                map.insert(scrubbed_key, val);
            }
        }
        _ => {}
    }
}

fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_else(|_| "null".into())
}

fn now_wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl McpProxySession {
    pub fn new(
        server_name: impl Into<String>,
        custom_rules: &[CustomRule],
    ) -> Result<Self, ScrubConfigError> {
        Self::with_config(
            server_name,
            &ScrubConfig {
                rules: custom_rules.to_vec(),
                ..ScrubConfig::default()
            },
        )
    }

    pub fn with_config(
        server_name: impl Into<String>,
        config: &ScrubConfig,
    ) -> Result<Self, ScrubConfigError> {
        let mut scrubber = Scrubber::with_config(config)?;
        let raw_name = server_name.into();
        let clean_name = sanitize_ansi_for_replay(&scrubber.scrub_str(&raw_name));
        Ok(Self {
            server_name: clean_name,
            clock: HlcTimestamp::now(3),
            scrubber,
            pending: HashMap::new(),
        })
    }

    pub fn observe_client_json(&mut self, msg: &Value) -> Vec<McpTraceRecord> {
        let mut out = Vec::new();
        match msg {
            Value::Array(batch) => {
                for item in batch {
                    out.extend(self.observe_single_client(item));
                }
            }
            single => out.extend(self.observe_single_client(single)),
        }
        out
    }

    fn observe_single_client(&mut self, item: &Value) -> Option<McpTraceRecord> {
        let method = item.get("method")?.as_str()?.to_string();
        let before = self.scrubber.redacted_count();
        let scrubbed_method = sanitize_ansi_for_replay(&self.scrubber.scrub_str(&method));
        let raw_params = item.get("params").cloned().unwrap_or(Value::Null);
        let tool_name = if method == "tools/call" {
            raw_params
                .get("name")
                .and_then(Value::as_str)
                .map(|n| sanitize_ansi_for_replay(&self.scrubber.scrub_str(n)))
        } else {
            None
        };
        let (params, params_truncated) = scrub_and_bound_json(&raw_params, &mut self.scrubber);

        if let Some(id) = item.get("id") {
            let delta = self.scrubber.redacted_count().saturating_sub(before);
            self.pending.insert(
                id_key(id),
                PendingMcpCall {
                    started_at: Instant::now(),
                    method: scrubbed_method,
                    tool_name,
                    params,
                    params_truncated,
                    redacted_before: delta,
                },
            );
            None
        } else {
            let redacted_count = self.scrubber.redacted_count().saturating_sub(before);
            let hlc = self.clock.tick(now_wall_ms());
            Some(McpTraceRecord {
                hlc,
                redacted_count,
                event: CoreEvent::Extension {
                    extension_id: "ext.mcp.v1".into(),
                    event_name: "mcp_notification".into(),
                    payload: json!({
                        "server": self.server_name,
                        "direction": "client_to_server",
                        "method": scrubbed_method,
                        "params": params,
                        "truncated": params_truncated,
                    }),
                },
            })
        }
    }

    pub fn observe_server_json(&mut self, msg: &Value) -> Vec<McpTraceRecord> {
        let mut out = Vec::new();
        match msg {
            Value::Array(batch) => {
                for item in batch {
                    if let Some(rec) = self.observe_single_server(item) {
                        out.push(rec);
                    }
                }
            }
            single => {
                if let Some(rec) = self.observe_single_server(single) {
                    out.push(rec);
                }
            }
        }
        out
    }

    fn observe_single_server(&mut self, item: &Value) -> Option<McpTraceRecord> {
        if let Some(method) = item.get("method").and_then(Value::as_str) {
            if item.get("id").is_none() {
                let before = self.scrubber.redacted_count();
                let scrubbed_method = sanitize_ansi_for_replay(&self.scrubber.scrub_str(method));
                let raw_params = item.get("params").cloned().unwrap_or(Value::Null);
                let (params, truncated) = scrub_and_bound_json(&raw_params, &mut self.scrubber);
                let redacted_count = self.scrubber.redacted_count().saturating_sub(before);
                let hlc = self.clock.tick(now_wall_ms());
                return Some(McpTraceRecord {
                    hlc,
                    redacted_count,
                    event: CoreEvent::Extension {
                        extension_id: "ext.mcp.v1".into(),
                        event_name: "mcp_notification".into(),
                        payload: json!({
                            "server": self.server_name,
                            "direction": "server_to_client",
                            "method": scrubbed_method,
                            "params": params,
                            "truncated": truncated,
                        }),
                    },
                });
            }
        }

        let id = item.get("id")?;
        let key = id_key(id);
        let pending = self.pending.remove(&key);
        let latency_ms = pending
            .as_ref()
            .map(|p| p.started_at.elapsed().as_millis() as u64)
            .unwrap_or(0);
        let before = self.scrubber.redacted_count();

        let has_rpc_error = item.get("error").is_some_and(|v| !v.is_null());
        let tool_is_error = item
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_error = has_rpc_error || tool_is_error;

        let raw_response = if has_rpc_error {
            item.get("error").cloned().unwrap_or(Value::Null)
        } else {
            item.get("result").cloned().unwrap_or(Value::Null)
        };
        let (response_payload, resp_truncated) =
            scrub_and_bound_json(&raw_response, &mut self.scrubber);
        let resp_redacted = self.scrubber.redacted_count().saturating_sub(before);

        let (method, tool_name, params, params_truncated, req_redacted) = match pending {
            Some(p) => (
                p.method,
                p.tool_name,
                p.params,
                p.params_truncated,
                p.redacted_before,
            ),
            None => ("unknown".into(), None, Value::Null, false, 0),
        };

        let hlc = self.clock.tick(now_wall_ms());
        Some(McpTraceRecord {
            hlc,
            redacted_count: req_redacted.saturating_add(resp_redacted),
            event: CoreEvent::Extension {
                extension_id: "ext.mcp.v1".into(),
                event_name: "mcp_exchange".into(),
                payload: json!({
                    "server": self.server_name,
                    "id": id,
                    "method": method,
                    "tool_name": tool_name,
                    "status": if is_error { "error" } else { "ok" },
                    "is_error": is_error,
                    "latency_ms": latency_ms,
                    "params": params,
                    "response": response_payload,
                    "truncated": params_truncated || resp_truncated,
                }),
            },
        })
    }

    pub fn finish_unresolved(&mut self) -> Vec<McpTraceRecord> {
        let remaining = std::mem::take(&mut self.pending);
        let mut records: Vec<_> = remaining
            .into_iter()
            .map(|(raw_id, p)| {
                let id_val =
                    serde_json::from_str::<Value>(&raw_id).unwrap_or(Value::String(raw_id));
                let hlc = self.clock.tick(now_wall_ms());
                McpTraceRecord {
                    hlc,
                    redacted_count: p.redacted_before,
                    event: CoreEvent::Extension {
                        extension_id: "ext.mcp.v1".into(),
                        event_name: "mcp_exchange".into(),
                        payload: json!({
                            "server": self.server_name,
                            "id": id_val,
                            "method": p.method,
                            "tool_name": p.tool_name,
                            "status": "incomplete",
                            "is_error": true,
                            "latency_ms": p.started_at.elapsed().as_millis() as u64,
                            "params": p.params,
                            "response": Value::Null,
                            "truncated": p.params_truncated,
                        }),
                    },
                }
            })
            .collect();
        records.sort_by_key(|r| r.hlc);
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_framed_and_newline_requests() {
        let tape = TapeArchive::decode(include_bytes!(
            "../../../spec/conformance/01_minimal_session.tape"
        ))
        .unwrap();
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let framed = format!("Content-Length: {}\r\n\r\n{}", request.len(), request);
        let mut output = Vec::new();
        serve(&tape, framed.as_bytes(), &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        let (_, body) = text.split_once("\r\n\r\n").unwrap();
        let result: Value = serde_json::from_str(body).unwrap();
        assert_eq!(result["id"], 1);
        assert_eq!(result["result"]["tools"].as_array().unwrap().len(), 8);
        let mut output = Vec::new();
        serve(&tape, format!("{request}\n").as_bytes(), &mut output).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&output).unwrap(), result);
    }

    #[test]
    fn notifications_are_ignored_and_queries_validated() {
        let tape = TapeArchive::decode(include_bytes!(
            "../../../spec/conformance/01_minimal_session.tape"
        ))
        .unwrap();
        assert!(handle(
            &tape,
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .is_none());
        assert!(call(
            &tape,
            "tape_search_logs",
            &json!({"query":"x","channel":"bad"})
        )
        .is_err());
        assert_eq!(
            call(&tape, "tape_summary", &json!({})).unwrap()["total_events"],
            tape.events.len()
        );
        assert_eq!(
            call(&tape, "sessions_list", &json!({})).unwrap()["sessions"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn proxy_session_correlates_and_scrubs_mcp_tool_exchange() {
        let custom = vec![CustomRule {
            kind: "CORP_KEY".into(),
            pattern: r"CORP_[0-9A-Z]{8}".into(),
        }];
        let mut proxy = McpProxySession::new("demo-mcp", &custom).unwrap();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "deploy_service",
                "arguments": {
                    "token": "ghp_ABCD1234EFGH5678IJKL9012",
                    "corp": "CORP_1234ABCD"
                }
            }
        });
        assert!(proxy.observe_client_json(&req).is_empty());

        let resp = json!({
            "jsonrpc": "2.0",
            "id": 42,
            "result": {
                "content": [{"type": "text", "text": "Bearer secret-jwt-value-999"}],
                "isError": false
            }
        });
        let records = proxy.observe_server_json(&resp);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].redacted_count, 3);
        let serialized = serde_json::to_string(&records[0].event).unwrap();
        assert!(!serialized.contains("ghp_ABCD1234EFGH5678IJKL9012"));
        assert!(!serialized.contains("CORP_1234ABCD"));
        assert!(!serialized.contains("secret-jwt-value-999"));
        assert!(serialized.contains("deploy_service"));
        assert!(serialized.contains("<DTP:REDACTED:GITHUB_TOKEN:"));
        assert!(serialized.contains("<DTP:REDACTED:CORP_KEY:"));
    }

    #[test]
    fn tape_get_spans_builds_causal_dag_with_otel_and_cycle_guard() {
        use dtp_codec::{
            EventEnvelope, ExportProfile, QosMode, RedactionAttestation, TapeManifest,
        };
        let osc = "\x1b]52;c;c2VjcmV0\x07";
        let events = vec![
            EventEnvelope {
                seq: 1,
                hlc: HlcTimestamp {
                    physical_ms: 1000,
                    logical: 0,
                    node_id: 1,
                },
                span_id: "sp-root".into(),
                parent_span_id: None,
                event: CoreEvent::SpanStart {
                    kind: "command".into(),
                    label: format!("zsh{osc}"),
                },
            },
            EventEnvelope {
                seq: 2,
                hlc: HlcTimestamp {
                    physical_ms: 1010,
                    logical: 0,
                    node_id: 1,
                },
                span_id: "sp-child-ok".into(),
                parent_span_id: Some("sp-root".into()),
                event: CoreEvent::SpanStart {
                    kind: "shell_command".into(),
                    label: "cargo check".into(),
                },
            },
            EventEnvelope {
                seq: 3,
                hlc: HlcTimestamp {
                    physical_ms: 1030,
                    logical: 0,
                    node_id: 1,
                },
                span_id: "sp-child-ok".into(),
                parent_span_id: Some("sp-root".into()),
                event: CoreEvent::SpanEnd {
                    exit_code: 0,
                    duration_ms: 20,
                },
            },
            EventEnvelope {
                seq: 4,
                hlc: HlcTimestamp {
                    physical_ms: 1040,
                    logical: 0,
                    node_id: 1,
                },
                span_id: "sp-child-fail".into(),
                parent_span_id: Some("sp-root".into()),
                event: CoreEvent::SpanStart {
                    kind: "http_tx".into(),
                    label: "POST /v1/charges".into(),
                },
            },
            EventEnvelope {
                seq: 5,
                hlc: HlcTimestamp {
                    physical_ms: 1041,
                    logical: 0,
                    node_id: 1,
                },
                span_id: "sp-child-fail".into(),
                parent_span_id: Some("sp-root".into()),
                event: CoreEvent::Extension {
                    extension_id: "ext.otel.v1".into(),
                    event_name: "span_attributes".into(),
                    payload: json!({
                        "name": "POST /v1/charges",
                        "attributes": {
                            "http.response.status_code": 502,
                            "service.name": format!("payments{osc}")
                        }
                    }),
                },
            },
            EventEnvelope {
                seq: 6,
                hlc: HlcTimestamp {
                    physical_ms: 1065,
                    logical: 0,
                    node_id: 1,
                },
                span_id: "sp-child-fail".into(),
                parent_span_id: Some("sp-root".into()),
                event: CoreEvent::SpanEnd {
                    exit_code: 1,
                    duration_ms: 25,
                },
            },
            // Synthetic two-node cycle (`cyc-a` <-> `cyc-b`) to prove cycle safety & open-span status.
            EventEnvelope {
                seq: 7,
                hlc: HlcTimestamp {
                    physical_ms: 1070,
                    logical: 0,
                    node_id: 1,
                },
                span_id: "cyc-a".into(),
                parent_span_id: Some("cyc-b".into()),
                event: CoreEvent::SpanStart {
                    kind: "otel_span".into(),
                    label: "cycle-a".into(),
                },
            },
            EventEnvelope {
                seq: 8,
                hlc: HlcTimestamp {
                    physical_ms: 1075,
                    logical: 0,
                    node_id: 1,
                },
                span_id: "cyc-b".into(),
                parent_span_id: Some("cyc-a".into()),
                event: CoreEvent::SpanStart {
                    kind: "otel_span".into(),
                    label: "cycle-b".into(),
                },
            },
        ];
        let manifest = TapeManifest {
            spec_version: "0.1.0".into(),
            session_id: "sess_spans".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            shell: "zsh".into(),
            qos_mode: QosMode::ZeroStall,
            export_profile: ExportProfile::Full,
            extensions: vec!["ext.otel.v1".into()],
            redaction: RedactionAttestation {
                ruleset_version: "dtp-scrub-0.1".into(),
                redacted_count: 0,
                local_map_excluded: true,
            },
        };
        let archive = TapeArchive::new(manifest, events).unwrap();
        let all = call(&archive, "tape_get_spans", &json!({})).unwrap();
        let spans = all["spans"].as_array().unwrap();
        assert_eq!(spans.len(), 5);
        assert_eq!(spans[0]["span_id"], "sp-root");
        assert_eq!(spans[0]["depth"], 0);
        assert_eq!(spans[0]["label"], "zsh");
        assert_eq!(spans[0]["status"], "in_progress");
        assert_eq!(
            spans[0]["child_span_ids"],
            json!(["sp-child-ok", "sp-child-fail"])
        );
        assert_eq!(spans[1]["span_id"], "sp-child-ok");
        assert_eq!(spans[1]["depth"], 1);
        assert_eq!(spans[1]["status"], "ok");
        assert_eq!(spans[2]["span_id"], "sp-child-fail");
        assert_eq!(spans[2]["depth"], 1);
        assert_eq!(spans[2]["status"], "error");
        assert_eq!(
            spans[2]["otel_attributes"]["http.response.status_code"],
            502
        );
        assert_eq!(spans[2]["otel_attributes"]["service.name"], "payments");
        assert!(!all.to_string().contains("c2VjcmV0"));

        let failed = call(&archive, "tape_get_spans", &json!({"failed_only": true})).unwrap();
        let failed_spans = failed["spans"].as_array().unwrap();
        assert_eq!(failed_spans.len(), 1);
        assert_eq!(failed_spans[0]["span_id"], "sp-child-fail");
        assert_eq!(failed_spans[0]["depth"], 1);

        assert!(call(&archive, "tape_get_spans", &json!({"failed_only": "nope"})).is_err());
    }
}
