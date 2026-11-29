use crate::CoreError;
use devtape_scrub::{OverlapScrubber, ScrubConfig, Scrubber};
use dtp_codec::{
    CoreEvent, EventEnvelope, ExportProfile, HlcTimestamp, QosMode, RedactionAttestation,
    StreamChannel, TapeArchive, TapeManifest, DEFAULT_MAX_UNCOMPRESSED_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    Auto,
    Asciicast,
    Otlp,
    McpJsonl,
}

impl ImportFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "asciicast" | "cast" | "asciinema" => Ok(Self::Asciicast),
            "otlp" | "otel" | "opentelemetry" => Ok(Self::Otlp),
            "mcp-jsonl" | "mcp_jsonl" | "mcp" => Ok(Self::McpJsonl),
            other => Err(format!(
                "unsupported import format '{other}' (expected 'auto', 'asciicast', 'otlp', or 'mcp-jsonl')"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportReport {
    pub source_format: String,
    pub session_id: String,
    pub events_emitted: usize,
    pub redacted_count: u64,
    pub ruleset_version: String,
    pub extensions: Vec<String>,
}

fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn generate_import_session_id(prefix: &str, raw: &str) -> String {
    let digest = blake3::hash(raw.as_bytes()).to_hex();
    format!("{prefix}-{}", &digest[..12])
}

fn scrub_json_value(v: &mut Value, s: &mut Scrubber) {
    match v {
        Value::String(x) => *x = s.scrub_str(x),
        Value::Array(arr) => {
            for item in arr {
                scrub_json_value(item, s);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut val) in old {
                scrub_json_value(&mut val, s);
                map.insert(s.scrub_str(&k), val);
            }
        }
        _ => {}
    }
}

fn detect_format(raw: &str) -> Result<ImportFormat, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Import("input file is empty".into()));
    }
    if let Ok(whole) = serde_json::from_str::<Value>(trimmed) {
        match &whole {
            Value::Object(map) => {
                if map.contains_key("resourceSpans") || map.contains_key("resourceLogs") {
                    return Ok(ImportFormat::Otlp);
                }
                if map.contains_key("version") {
                    return Ok(ImportFormat::Asciicast);
                }
                if map.contains_key("hlc") && map.contains_key("event") {
                    return Ok(ImportFormat::McpJsonl);
                }
            }
            Value::Array(items) => {
                if items.iter().any(|item| {
                    item.as_object().is_some_and(|m| {
                        m.contains_key("resourceSpans") || m.contains_key("resourceLogs")
                    })
                }) {
                    return Ok(ImportFormat::Otlp);
                }
            }
            _ => {}
        }
    }

    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let first: Value = serde_json::from_str(l).map_err(|e| {
            CoreError::Import(format!(
                "could not auto-detect format from first JSON record: {e}"
            ))
        })?;
        if let Some(map) = first.as_object() {
            if map.contains_key("version") {
                return Ok(ImportFormat::Asciicast);
            }
            if map.contains_key("resourceSpans") || map.contains_key("resourceLogs") {
                return Ok(ImportFormat::Otlp);
            }
            if map.contains_key("hlc") && map.contains_key("event") {
                return Ok(ImportFormat::McpJsonl);
            }
        }
        break;
    }

    Err(CoreError::Import(
        "unrecognized input format (expected asciicast v2/v3, OTLP JSON, or mcp-jsonl)".into(),
    ))
}

/// Imports an external session trace (`asciinema` v2/v3 `.cast`, OpenTelemetry `OTLP/JSON`,
/// or `devtape mcp-proxy` JSONL) into a scrubbed, Blake3-verified DTP v0.1 `TapeArchive`.
pub fn import_to_archive(
    raw: &str,
    format: ImportFormat,
    scrub_config: &ScrubConfig,
    session_id_override: Option<&str>,
) -> Result<(TapeArchive, ImportReport), CoreError> {
    if raw.len() > DEFAULT_MAX_UNCOMPRESSED_BYTES {
        return Err(CoreError::Import(format!(
            "import input size {} exceeds safety limit {}",
            raw.len(),
            DEFAULT_MAX_UNCOMPRESSED_BYTES
        )));
    }
    let resolved = match format {
        ImportFormat::Auto => detect_format(raw)?,
        explicit => explicit,
    };
    match resolved {
        ImportFormat::Auto => unreachable!(),
        ImportFormat::Asciicast => import_asciicast(raw, scrub_config, session_id_override),
        ImportFormat::Otlp => import_otlp(raw, scrub_config, session_id_override),
        ImportFormat::McpJsonl => import_mcp_jsonl(raw, scrub_config, session_id_override),
    }
}

fn import_asciicast(
    raw: &str,
    scrub_config: &ScrubConfig,
    session_id_override: Option<&str>,
) -> Result<(TapeArchive, ImportReport), CoreError> {
    let mut lines = raw.lines().enumerate().filter_map(|(idx, line)| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            None
        } else {
            Some((idx + 1, trimmed))
        }
    });

    let Some((header_line, header_raw)) = lines.next() else {
        return Err(CoreError::Import("asciicast input has no header".into()));
    };
    let header: Value = serde_json::from_str(header_raw).map_err(|e| {
        CoreError::Import(format!(
            "invalid asciicast header at line {header_line}: {e}"
        ))
    })?;
    let version = header
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| CoreError::Import("asciicast header missing numeric 'version'".into()))?;
    if version != 2 && version != 3 {
        return Err(CoreError::Import(format!(
            "unsupported asciicast version {version} (expected 2 or 3)"
        )));
    }

    let mut meta_scrubber = Scrubber::with_config(scrub_config)?;
    let mut stdout_scrubber = OverlapScrubber::with_config(scrub_config)?;
    let mut stdin_scrubber = OverlapScrubber::with_config(scrub_config)?;

    let base_ms = header
        .get("timestamp")
        .and_then(Value::as_u64)
        .map(|secs| secs.saturating_mul(1_000))
        .unwrap_or_else(now_wall_ms);

    let raw_shell = header
        .get("env")
        .and_then(|env| env.get("SHELL"))
        .and_then(Value::as_str)
        .unwrap_or("asciicast");
    let shell = meta_scrubber.scrub_str(raw_shell);

    let raw_label = header
        .get("command")
        .and_then(Value::as_str)
        .or_else(|| header.get("title").and_then(Value::as_str))
        .unwrap_or("asciicast-session");
    let label = meta_scrubber.scrub_str(raw_label);

    let session_id = if let Some(explicit) = session_id_override {
        meta_scrubber.scrub_str(explicit.trim())
    } else {
        generate_import_session_id("cast", raw)
    };

    let root_span_id = "sp_cast_0001".to_string();
    let mut clock = HlcTimestamp {
        physical_ms: base_ms,
        logical: 0,
        node_id: 1,
    };
    let mut events: Vec<EventEnvelope> = Vec::new();
    let mut extensions_set: BTreeSet<String> = BTreeSet::new();

    events.push(EventEnvelope {
        seq: 1,
        hlc: clock,
        span_id: root_span_id.clone(),
        parent_span_id: None,
        event: CoreEvent::SessionStart {
            sanitized_cwd: ".".into(),
            env_fingerprint: format!("asciicast-v{version}"),
        },
    });
    events.push(EventEnvelope {
        seq: 2,
        hlc: clock.tick(base_ms),
        span_id: root_span_id.clone(),
        parent_span_id: None,
        event: CoreEvent::SpanStart {
            kind: "command".into(),
            label,
        },
    });

    let mut accum_sec = 0.0f64;
    let mut last_wall_ms = base_ms;
    let mut exit_code: i32 = 0;

    for (line_no, line) in lines {
        let arr: Value = serde_json::from_str(line).map_err(|e| {
            CoreError::Import(format!("invalid asciicast event at line {line_no}: {e}"))
        })?;
        let Some(items) = arr.as_array() else {
            return Err(CoreError::Import(format!(
                "asciicast event at line {line_no} must be a JSON array"
            )));
        };
        if items.len() < 3 {
            return Err(CoreError::Import(format!(
                "asciicast event at line {line_no} requires [time, code, data]"
            )));
        }
        let raw_time = items[0].as_f64().ok_or_else(|| {
            CoreError::Import(format!(
                "asciicast event at line {line_no} has non-numeric timestamp"
            ))
        })?;
        if !raw_time.is_finite() || raw_time < 0.0 {
            return Err(CoreError::Import(format!(
                "asciicast event at line {line_no} has invalid timestamp {raw_time}"
            )));
        }
        let elapsed_sec = if version == 3 {
            accum_sec += raw_time;
            accum_sec
        } else {
            raw_time
        };
        let wall_ms = base_ms.saturating_add((elapsed_sec * 1_000.0).round() as u64);
        last_wall_ms = last_wall_ms.max(wall_ms);

        let code = items[1].as_str().unwrap_or("");
        let data_str = match &items[2] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };

        match code {
            "o" => {
                let scrubbed = stdout_scrubber.push_chunk(&data_str);
                if !scrubbed.is_empty() {
                    let seq = events.len() as u64 + 1;
                    events.push(EventEnvelope {
                        seq,
                        hlc: clock.tick(wall_ms),
                        span_id: root_span_id.clone(),
                        parent_span_id: None,
                        event: CoreEvent::StreamChunk {
                            channel: StreamChannel::Stdout,
                            data: scrubbed,
                        },
                    });
                }
            }
            "e" => {
                let scrubbed = meta_scrubber.scrub_str(&data_str);
                if !scrubbed.is_empty() {
                    let seq = events.len() as u64 + 1;
                    events.push(EventEnvelope {
                        seq,
                        hlc: clock.tick(wall_ms),
                        span_id: root_span_id.clone(),
                        parent_span_id: None,
                        event: CoreEvent::StreamChunk {
                            channel: StreamChannel::Stderr,
                            data: scrubbed,
                        },
                    });
                }
            }
            "i" => {
                let scrubbed = stdin_scrubber.push_chunk(&data_str);
                if !scrubbed.is_empty() {
                    let seq = events.len() as u64 + 1;
                    events.push(EventEnvelope {
                        seq,
                        hlc: clock.tick(wall_ms),
                        span_id: root_span_id.clone(),
                        parent_span_id: None,
                        event: CoreEvent::StreamChunk {
                            channel: StreamChannel::Stdin,
                            data: scrubbed,
                        },
                    });
                }
            }
            "m" => {
                extensions_set.insert("ext.asciicast.v1".into());
                let clean = meta_scrubber.scrub_str(&data_str);
                let seq = events.len() as u64 + 1;
                events.push(EventEnvelope {
                    seq,
                    hlc: clock.tick(wall_ms),
                    span_id: root_span_id.clone(),
                    parent_span_id: None,
                    event: CoreEvent::Extension {
                        extension_id: "ext.asciicast.v1".into(),
                        event_name: "marker".into(),
                        payload: json!({ "label": clean }),
                    },
                });
            }
            "r" => {
                extensions_set.insert("ext.asciicast.v1".into());
                let clean = meta_scrubber.scrub_str(&data_str);
                let seq = events.len() as u64 + 1;
                events.push(EventEnvelope {
                    seq,
                    hlc: clock.tick(wall_ms),
                    span_id: root_span_id.clone(),
                    parent_span_id: None,
                    event: CoreEvent::Extension {
                        extension_id: "ext.asciicast.v1".into(),
                        event_name: "resize".into(),
                        payload: json!({ "size": clean }),
                    },
                });
            }
            "x" => {
                if let Ok(parsed) = data_str.trim().parse::<i32>() {
                    exit_code = parsed;
                }
            }
            _ => {}
        }
    }

    let rem_stdout = stdout_scrubber.finish();
    if !rem_stdout.is_empty() {
        let seq = events.len() as u64 + 1;
        events.push(EventEnvelope {
            seq,
            hlc: clock.tick(last_wall_ms),
            span_id: root_span_id.clone(),
            parent_span_id: None,
            event: CoreEvent::StreamChunk {
                channel: StreamChannel::Stdout,
                data: rem_stdout,
            },
        });
    }
    let rem_stdin = stdin_scrubber.finish();
    if !rem_stdin.is_empty() {
        let seq = events.len() as u64 + 1;
        events.push(EventEnvelope {
            seq,
            hlc: clock.tick(last_wall_ms),
            span_id: root_span_id.clone(),
            parent_span_id: None,
            event: CoreEvent::StreamChunk {
                channel: StreamChannel::Stdin,
                data: rem_stdin,
            },
        });
    }

    let duration_ms = last_wall_ms.saturating_sub(base_ms);
    let span_end_seq = events.len() as u64 + 1;
    events.push(EventEnvelope {
        seq: span_end_seq,
        hlc: clock.tick(last_wall_ms),
        span_id: root_span_id.clone(),
        parent_span_id: None,
        event: CoreEvent::SpanEnd {
            exit_code,
            duration_ms,
        },
    });
    let session_end_seq = events.len() as u64 + 1;
    events.push(EventEnvelope {
        seq: session_end_seq,
        hlc: clock.tick(last_wall_ms),
        span_id: root_span_id,
        parent_span_id: None,
        event: CoreEvent::SessionEnd {
            total_events: session_end_seq,
            duration_ms,
        },
    });

    let redacted_count = meta_scrubber.redacted_count()
        + stdout_scrubber.redacted_count()
        + stdin_scrubber.redacted_count();
    let ruleset_version = meta_scrubber.ruleset_version().to_string();
    let extensions: Vec<String> = extensions_set.into_iter().collect();

    let manifest = TapeManifest {
        spec_version: "0.1.0".into(),
        session_id: session_id.clone(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        shell,
        qos_mode: QosMode::Lossless,
        export_profile: ExportProfile::Full,
        extensions: extensions.clone(),
        redaction: RedactionAttestation {
            ruleset_version: ruleset_version.clone(),
            redacted_count,
            local_map_excluded: true,
        },
    };
    let events_emitted = events.len();
    let archive = TapeArchive::new(manifest, events)?;
    let report = ImportReport {
        source_format: format!("asciicast-v{version}"),
        session_id,
        events_emitted,
        redacted_count,
        ruleset_version,
        extensions,
    };
    Ok((archive, report))
}

fn parse_otlp_nanos_ms(val: Option<&Value>) -> Option<u64> {
    let v = val?;
    let nanos: u128 = match v {
        Value::Number(n) => u128::from(n.as_u64()?),
        Value::String(s) => s.trim().parse::<u128>().ok()?,
        _ => return None,
    };
    if nanos == 0 {
        return None;
    }
    Some((nanos / 1_000_000).min(u64::MAX as u128) as u64)
}

fn parse_otlp_any_value(val: &Value, scrubber: &mut Scrubber) -> Value {
    let Some(obj) = val.as_object() else {
        let mut cloned = val.clone();
        scrub_json_value(&mut cloned, scrubber);
        return cloned;
    };
    if let Some(s) = obj.get("stringValue").and_then(Value::as_str) {
        return Value::String(scrubber.scrub_str(s));
    }
    if let Some(i) = obj.get("intValue") {
        if let Some(n) = i.as_i64() {
            return json!(n);
        }
        if let Some(s) = i.as_str().and_then(|raw| raw.parse::<i64>().ok()) {
            return json!(s);
        }
    }
    if let Some(d) = obj.get("doubleValue").and_then(Value::as_f64) {
        return json!(d);
    }
    if let Some(b) = obj.get("boolValue").and_then(Value::as_bool) {
        return json!(b);
    }
    if let Some(arr) = obj
        .get("arrayValue")
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        return Value::Array(
            arr.iter()
                .map(|v| parse_otlp_any_value(v, scrubber))
                .collect(),
        );
    }
    if let Some(kvlist) = obj
        .get("kvlistValue")
        .and_then(|k| k.get("values"))
        .and_then(Value::as_array)
    {
        let mut map = serde_json::Map::new();
        for entry in kvlist {
            if let (Some(k), Some(v)) =
                (entry.get("key").and_then(Value::as_str), entry.get("value"))
            {
                map.insert(scrubber.scrub_str(k), parse_otlp_any_value(v, scrubber));
            }
        }
        return Value::Object(map);
    }
    Value::Null
}

fn parse_otlp_attributes(
    attrs: Option<&Value>,
    scrubber: &mut Scrubber,
) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let Some(arr) = attrs.and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let Some(key) = item.get("key").and_then(Value::as_str) else {
            continue;
        };
        let clean_key = scrubber.scrub_str(key);
        let clean_val = item
            .get("value")
            .map(|v| parse_otlp_any_value(v, scrubber))
            .unwrap_or(Value::Null);
        out.insert(clean_key, clean_val);
    }
    out
}

fn is_zero_span_id(id: &str) -> bool {
    let trimmed = id.trim();
    trimmed.is_empty() || trimmed.bytes().all(|b| b == b'0')
}

struct TimedCandidate {
    wall_ms: u64,
    order_tie: u32,
    span_id: String,
    parent_span_id: Option<String>,
    event: CoreEvent,
}

fn parse_otlp_batches(raw: &str) -> Result<Vec<Value>, CoreError> {
    let trimmed = raw.trim();
    if let Ok(whole) = serde_json::from_str::<Value>(trimmed) {
        return match whole {
            Value::Array(items) => Ok(items),
            single => Ok(vec![single]),
        };
    }
    let mut batches = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let parsed: Value = serde_json::from_str(l).map_err(|e| {
            CoreError::Import(format!("invalid OTLP JSON at line {}: {e}", idx + 1))
        })?;
        batches.push(parsed);
    }
    if batches.is_empty() {
        return Err(CoreError::Import("OTLP input contained no batches".into()));
    }
    Ok(batches)
}

fn import_otlp(
    raw: &str,
    scrub_config: &ScrubConfig,
    session_id_override: Option<&str>,
) -> Result<(TapeArchive, ImportReport), CoreError> {
    let batches = parse_otlp_batches(raw)?;
    let mut scrubber = Scrubber::with_config(scrub_config)?;

    let mut detected_os: Option<String> = None;
    let mut detected_arch: Option<String> = None;
    let mut detected_service: Option<String> = None;
    let mut candidates: Vec<TimedCandidate> = Vec::new();
    let mut extensions_set: BTreeSet<String> = BTreeSet::new();
    let root_span_id = "sp_otel_root".to_string();

    for batch in &batches {
        if let Some(res_spans) = batch.get("resourceSpans").and_then(Value::as_array) {
            for rs in res_spans {
                let res_attrs = parse_otlp_attributes(
                    rs.get("resource").and_then(|r| r.get("attributes")),
                    &mut scrubber,
                );
                if detected_os.is_none() {
                    detected_os = res_attrs
                        .get("os.type")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                if detected_arch.is_none() {
                    detected_arch = res_attrs
                        .get("host.arch")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                if detected_service.is_none() {
                    detected_service = res_attrs
                        .get("service.name")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }

                let scope_list = rs
                    .get("scopeSpans")
                    .or_else(|| rs.get("instrumentationLibrarySpans"))
                    .and_then(Value::as_array);
                let Some(scopes) = scope_list else {
                    continue;
                };
                for scope in scopes {
                    let Some(spans) = scope.get("spans").and_then(Value::as_array) else {
                        continue;
                    };
                    for span in spans {
                        let raw_span_id = span
                            .get("spanId")
                            .and_then(Value::as_str)
                            .filter(|s| !is_zero_span_id(s))
                            .unwrap_or("sp_otel_anon");
                        let span_id = scrubber.scrub_str(raw_span_id);
                        let parent_span_id = span
                            .get("parentSpanId")
                            .and_then(Value::as_str)
                            .filter(|s| !is_zero_span_id(s))
                            .map(|s| scrubber.scrub_str(s))
                            .or_else(|| Some(root_span_id.clone()));

                        let start_ms = parse_otlp_nanos_ms(span.get("startTimeUnixNano"))
                            .unwrap_or_else(now_wall_ms);
                        let end_ms = parse_otlp_nanos_ms(span.get("endTimeUnixNano"))
                            .unwrap_or(start_ms)
                            .max(start_ms);
                        let duration_ms = end_ms.saturating_sub(start_ms);

                        let name = scrubber.scrub_str(
                            span.get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("otel-span"),
                        );
                        let attrs = parse_otlp_attributes(span.get("attributes"), &mut scrubber);

                        let http_method = attrs
                            .get("http.request.method")
                            .or_else(|| attrs.get("http.method"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let kind = if http_method.is_some() {
                            "http_tx"
                        } else if attrs.contains_key("process.command")
                            || attrs.contains_key("process.command_line")
                        {
                            "command"
                        } else {
                            "otel_span"
                        };

                        candidates.push(TimedCandidate {
                            wall_ms: start_ms,
                            order_tie: 0,
                            span_id: span_id.clone(),
                            parent_span_id: parent_span_id.clone(),
                            event: CoreEvent::SpanStart {
                                kind: kind.into(),
                                label: name.clone(),
                            },
                        });

                        if !attrs.is_empty() {
                            extensions_set.insert("ext.otel.v1".into());
                            candidates.push(TimedCandidate {
                                wall_ms: start_ms,
                                order_tie: 1,
                                span_id: span_id.clone(),
                                parent_span_id: parent_span_id.clone(),
                                event: CoreEvent::Extension {
                                    extension_id: "ext.otel.v1".into(),
                                    event_name: "span_attributes".into(),
                                    payload: json!({
                                        "name": name,
                                        "attributes": attrs,
                                    }),
                                },
                            });
                        }

                        if let Some(method) = http_method {
                            extensions_set.insert("ext.http.v1".into());
                            let url = attrs
                                .get("url.full")
                                .or_else(|| attrs.get("http.url"))
                                .or_else(|| attrs.get("url.path"))
                                .and_then(Value::as_str)
                                .unwrap_or("/")
                                .to_string();
                            let status = attrs
                                .get("http.response.status_code")
                                .or_else(|| attrs.get("http.status_code"))
                                .and_then(Value::as_i64)
                                .unwrap_or(200);
                            candidates.push(TimedCandidate {
                                wall_ms: end_ms,
                                order_tie: 2,
                                span_id: span_id.clone(),
                                parent_span_id: parent_span_id.clone(),
                                event: CoreEvent::Extension {
                                    extension_id: "ext.http.v1".into(),
                                    event_name: "http_exchange".into(),
                                    payload: json!({
                                        "method": method,
                                        "url": url,
                                        "request_headers": [],
                                        "response_headers": [],
                                        "request_body": "",
                                        "response_body": "",
                                        "request_body_truncated": false,
                                        "response_body_truncated": false,
                                        "status": status,
                                        "latency_ms": duration_ms,
                                        "request_bytes": 0,
                                        "response_bytes": 0,
                                        "bytes": 0,
                                    }),
                                },
                            });
                        }

                        if let Some(span_events) = span.get("events").and_then(Value::as_array) {
                            for ev in span_events {
                                let ev_ms = parse_otlp_nanos_ms(ev.get("timeUnixNano"))
                                    .unwrap_or(start_ms)
                                    .max(start_ms);
                                let ev_name = scrubber.scrub_str(
                                    ev.get("name").and_then(Value::as_str).unwrap_or("event"),
                                );
                                let ev_attrs =
                                    parse_otlp_attributes(ev.get("attributes"), &mut scrubber);
                                let is_exc = ev_name == "exception"
                                    || ev_attrs.contains_key("exception.message")
                                    || ev_attrs.contains_key("exception.stacktrace");
                                let detail = ev_attrs
                                    .get("exception.message")
                                    .or_else(|| ev_attrs.get("message"))
                                    .and_then(Value::as_str)
                                    .map(|m| format!("{ev_name}: {m}\n"))
                                    .unwrap_or_else(|| format!("{ev_name}\n"));
                                candidates.push(TimedCandidate {
                                    wall_ms: ev_ms,
                                    order_tie: 1,
                                    span_id: span_id.clone(),
                                    parent_span_id: parent_span_id.clone(),
                                    event: CoreEvent::StreamChunk {
                                        channel: if is_exc {
                                            StreamChannel::Stderr
                                        } else {
                                            StreamChannel::Stdout
                                        },
                                        data: detail,
                                    },
                                });
                            }
                        }

                        let status_obj = span.get("status");
                        let status_err = status_obj.is_some_and(|st| {
                            st.get("code").and_then(Value::as_i64) == Some(2)
                                || st.get("code").and_then(Value::as_str)
                                    == Some("STATUS_CODE_ERROR")
                        });
                        let explicit_exit = attrs
                            .get("process.exit.code")
                            .and_then(Value::as_i64)
                            .and_then(|c| i32::try_from(c).ok());
                        let http_5xx = attrs
                            .get("http.response.status_code")
                            .or_else(|| attrs.get("http.status_code"))
                            .and_then(Value::as_i64)
                            .is_some_and(|s| s >= 500);
                        let exit_code =
                            explicit_exit.unwrap_or(if status_err || http_5xx { 1 } else { 0 });

                        candidates.push(TimedCandidate {
                            wall_ms: end_ms,
                            order_tie: 3,
                            span_id,
                            parent_span_id,
                            event: CoreEvent::SpanEnd {
                                exit_code,
                                duration_ms,
                            },
                        });
                    }
                }
            }
        }

        if let Some(res_logs) = batch.get("resourceLogs").and_then(Value::as_array) {
            for rl in res_logs {
                let scope_logs = rl
                    .get("scopeLogs")
                    .or_else(|| rl.get("instrumentationLibraryLogs"))
                    .and_then(Value::as_array);
                let Some(scopes) = scope_logs else {
                    continue;
                };
                for scope in scopes {
                    let Some(records) = scope.get("logRecords").and_then(Value::as_array) else {
                        continue;
                    };
                    for rec in records {
                        let ts_ms = parse_otlp_nanos_ms(rec.get("timeUnixNano"))
                            .or_else(|| parse_otlp_nanos_ms(rec.get("observedTimeUnixNano")))
                            .unwrap_or_else(now_wall_ms);
                        let span_id = rec
                            .get("spanId")
                            .and_then(Value::as_str)
                            .filter(|s| !is_zero_span_id(s))
                            .map(|s| scrubber.scrub_str(s))
                            .unwrap_or_else(|| root_span_id.clone());
                        let severity = rec
                            .get("severityNumber")
                            .and_then(Value::as_i64)
                            .unwrap_or(9);
                        let body_val = rec
                            .get("body")
                            .map(|b| parse_otlp_any_value(b, &mut scrubber))
                            .unwrap_or(Value::Null);
                        let mut text = match body_val {
                            Value::String(s) => s,
                            Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        if !text.is_empty() && !text.ends_with('\n') {
                            text.push('\n');
                        }
                        if !text.is_empty() {
                            candidates.push(TimedCandidate {
                                wall_ms: ts_ms,
                                order_tie: 1,
                                span_id,
                                parent_span_id: Some(root_span_id.clone()),
                                event: CoreEvent::StreamChunk {
                                    channel: if severity >= 17 {
                                        StreamChannel::Stderr
                                    } else {
                                        StreamChannel::Stdout
                                    },
                                    data: text,
                                },
                            });
                        }
                    }
                }
            }
        }
    }

    candidates.sort_by(|a, b| {
        a.wall_ms
            .cmp(&b.wall_ms)
            .then_with(|| a.order_tie.cmp(&b.order_tie))
    });

    let base_ms = candidates
        .first()
        .map(|c| c.wall_ms)
        .unwrap_or_else(now_wall_ms);
    let last_ms = candidates.last().map(|c| c.wall_ms).unwrap_or(base_ms);
    let mut clock = HlcTimestamp {
        physical_ms: base_ms,
        logical: 0,
        node_id: 2,
    };

    let mut events = Vec::with_capacity(candidates.len() + 2);
    events.push(EventEnvelope {
        seq: 1,
        hlc: clock,
        span_id: root_span_id.clone(),
        parent_span_id: None,
        event: CoreEvent::SessionStart {
            sanitized_cwd: ".".into(),
            env_fingerprint: detected_service
                .clone()
                .unwrap_or_else(|| "otlp-import".into()),
        },
    });
    for c in candidates {
        let seq = events.len() as u64 + 1;
        events.push(EventEnvelope {
            seq,
            hlc: clock.tick(c.wall_ms),
            span_id: c.span_id,
            parent_span_id: c.parent_span_id,
            event: c.event,
        });
    }
    let duration_ms = last_ms.saturating_sub(base_ms);
    let end_seq = events.len() as u64 + 1;
    events.push(EventEnvelope {
        seq: end_seq,
        hlc: clock.tick(last_ms),
        span_id: root_span_id,
        parent_span_id: None,
        event: CoreEvent::SessionEnd {
            total_events: end_seq,
            duration_ms,
        },
    });

    let session_id = if let Some(explicit) = session_id_override {
        scrubber.scrub_str(explicit)
    } else {
        generate_import_session_id("otlp", raw)
    };
    let redacted_count = scrubber.redacted_count();
    let ruleset_version = scrubber.ruleset_version().to_string();
    let extensions: Vec<String> = extensions_set.into_iter().collect();

    let manifest = TapeManifest {
        spec_version: "0.1.0".into(),
        session_id: session_id.clone(),
        os: detected_os.unwrap_or_else(|| std::env::consts::OS.into()),
        arch: detected_arch.unwrap_or_else(|| std::env::consts::ARCH.into()),
        shell: detected_service.unwrap_or_else(|| "opentelemetry".into()),
        qos_mode: QosMode::Lossless,
        export_profile: ExportProfile::Full,
        extensions: extensions.clone(),
        redaction: RedactionAttestation {
            ruleset_version: ruleset_version.clone(),
            redacted_count,
            local_map_excluded: true,
        },
    };
    let events_emitted = events.len();
    let archive = TapeArchive::new(manifest, events)?;
    let report = ImportReport {
        source_format: "otlp-json".into(),
        session_id,
        events_emitted,
        redacted_count,
        ruleset_version,
        extensions,
    };
    Ok((archive, report))
}

#[derive(Deserialize)]
struct RawMcpTraceLine {
    hlc: HlcTimestamp,
    #[serde(default)]
    redacted_count: u64,
    event: CoreEvent,
}

fn import_mcp_jsonl(
    raw: &str,
    scrub_config: &ScrubConfig,
    session_id_override: Option<&str>,
) -> Result<(TapeArchive, ImportReport), CoreError> {
    let mut scrubber = Scrubber::with_config(scrub_config)?;
    let mut rows: Vec<RawMcpTraceLine> = Vec::new();
    let mut prior_redacted = 0u64;

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parsed: RawMcpTraceLine = serde_json::from_str(trimmed).map_err(|e| {
            CoreError::Import(format!("invalid mcp-jsonl record at line {}: {e}", idx + 1))
        })?;
        prior_redacted = prior_redacted.saturating_add(parsed.redacted_count);
        match &mut parsed.event {
            CoreEvent::Extension {
                extension_id,
                event_name,
                payload,
            } => {
                *extension_id = scrubber.scrub_str(extension_id);
                *event_name = scrubber.scrub_str(event_name);
                scrub_json_value(payload, &mut scrubber);
            }
            CoreEvent::StreamChunk { data, .. } => {
                *data = scrubber.scrub_str(data);
            }
            _ => {}
        }
        rows.push(parsed);
    }

    if rows.is_empty() {
        return Err(CoreError::Import(
            "mcp-jsonl input contained no trace records".into(),
        ));
    }
    rows.sort_by_key(|r| r.hlc);

    let base_ms = rows[0].hlc.physical_ms;
    let last_ms = rows.last().map(|r| r.hlc.physical_ms).unwrap_or(base_ms);
    let root_span_id = "sp_mcp_import".to_string();
    let mut clock = HlcTimestamp {
        physical_ms: base_ms,
        logical: 0,
        node_id: 3,
    };

    let mut extensions_set = BTreeSet::new();
    let mut events = Vec::with_capacity(rows.len() + 2);
    events.push(EventEnvelope {
        seq: 1,
        hlc: clock,
        span_id: root_span_id.clone(),
        parent_span_id: None,
        event: CoreEvent::SessionStart {
            sanitized_cwd: ".".into(),
            env_fingerprint: "mcp-jsonl-import".into(),
        },
    });
    for row in rows {
        if let CoreEvent::Extension {
            ref extension_id, ..
        } = row.event
        {
            extensions_set.insert(extension_id.clone());
        }
        let seq = events.len() as u64 + 1;
        let merged = clock.merge(row.hlc, row.hlc.physical_ms);
        events.push(EventEnvelope {
            seq,
            hlc: merged,
            span_id: root_span_id.clone(),
            parent_span_id: None,
            event: row.event,
        });
    }
    let duration_ms = last_ms.saturating_sub(base_ms);
    let end_seq = events.len() as u64 + 1;
    events.push(EventEnvelope {
        seq: end_seq,
        hlc: clock.tick(last_ms),
        span_id: root_span_id,
        parent_span_id: None,
        event: CoreEvent::SessionEnd {
            total_events: end_seq,
            duration_ms,
        },
    });

    let session_id = if let Some(explicit) = session_id_override {
        scrubber.scrub_str(explicit)
    } else {
        generate_import_session_id("mcp", raw)
    };
    let redacted_count = prior_redacted.saturating_add(scrubber.redacted_count());
    let ruleset_version = scrubber.ruleset_version().to_string();
    let extensions: Vec<String> = extensions_set.into_iter().collect();

    let manifest = TapeManifest {
        spec_version: "0.1.0".into(),
        session_id: session_id.clone(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        shell: "mcp-proxy".into(),
        qos_mode: QosMode::Lossless,
        export_profile: ExportProfile::Full,
        extensions: extensions.clone(),
        redaction: RedactionAttestation {
            ruleset_version: ruleset_version.clone(),
            redacted_count,
            local_map_excluded: true,
        },
    };
    let events_emitted = events.len();
    let archive = TapeArchive::new(manifest, events)?;
    let report = ImportReport {
        source_format: "mcp-jsonl".into(),
        session_id,
        events_emitted,
        redacted_count,
        ruleset_version,
        extensions,
    };
    Ok((archive, report))
}

/// Renders a sanitized DTP v0.1 `TapeArchive` into standard asciicast v2 (`.cast`) JSONL.
/// Dangerous replay sequences (`OSC 52` clipboard writes and window-title manipulation)
/// are stripped statefully across chunks before emitting frames.
pub fn render_asciicast_v2(archive: &TapeArchive) -> Result<String, CoreError> {
    let mut sanitized = archive.clone();
    dtp_wasm::sanitize_archive(&mut sanitized);
    let base_ms = sanitized
        .events
        .first()
        .map(|e| e.hlc.physical_ms)
        .unwrap_or(0);
    let timestamp_secs = base_ms / 1_000;

    let mut out = String::new();
    let header = json!({
        "version": 2,
        "width": 80,
        "height": 24,
        "timestamp": timestamp_secs,
        "title": format!("devtape:{}", sanitized.manifest.session_id),
        "env": {
            "SHELL": sanitized.manifest.shell,
            "TERM": "xterm-256color",
        }
    });
    out.push_str(&serde_json::to_string(&header)?);
    out.push('\n');

    for env in &sanitized.events {
        if let CoreEvent::StreamChunk { channel, data } = &env.event {
            if data.is_empty() {
                continue;
            }
            let elapsed_secs = (env.hlc.physical_ms.saturating_sub(base_ms)) as f64 / 1_000.0;
            let code = match channel {
                StreamChannel::Stdin => "i",
                StreamChannel::Stdout | StreamChannel::Stderr => "o",
            };
            let rounded = (elapsed_secs * 1_000_000.0).round() / 1_000_000.0;
            let frame = json!([rounded, code, data]);
            out.push_str(&serde_json::to_string(&frame)?);
            out.push('\n');
        }
    }

    Ok(out)
}
