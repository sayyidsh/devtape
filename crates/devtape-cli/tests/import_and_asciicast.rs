#![forbid(unsafe_code)]

use dtp_codec::{
    CoreEvent, EventEnvelope, ExportProfile, HlcTimestamp, QosMode, RedactionAttestation,
    StreamChannel, TapeArchive, TapeManifest,
};
use serde_json::{json, Value};
use std::fs;
use std::process::Command;

#[test]
fn import_asciicast_v2_and_v3_scrubs_split_secrets_and_roundtrips_cast_export() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Asciicast v2 with secrets split across stdout and stderr frames.
    let cast_v2 = concat!(
        "{\"version\":2,\"width\":100,\"height\":30,\"timestamp\":1764000000,\"command\":\"cargo test\",\"env\":{\"SHELL\":\"/bin/zsh\"}}\n",
        "[0.10, \"o\", \"Deploying with key=sk-proj-123456\"]\n",
        "[0.15, \"e\", \"Request failed: sk-proj-654321\"]\n",
        "[0.20, \"e\", \"0987zyxwvutsrqponml\\n\"]\n",
        "[0.25, \"o\", \"7890abcdefghijklmno\\r\\n\"]\n",
        "[0.40, \"i\", \"y\\n\"]\n",
        "[0.55, \"m\", \"checkpoint-1\"]\n"
    );
    let cast_v2_path = dir.path().join("demo_v2.cast");
    let out_v2_tape = dir.path().join("demo_v2.tape");
    fs::write(&cast_v2_path, cast_v2).unwrap();

    let imp_v2 = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "import",
            cast_v2_path.to_str().unwrap(),
            "--json",
            "--out",
            out_v2_tape.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        imp_v2.status.success(),
        "{}",
        String::from_utf8_lossy(&imp_v2.stderr)
    );
    let rep_v2: Value = serde_json::from_slice(&imp_v2.stdout).unwrap();
    assert_eq!(rep_v2["source_format"], "asciicast-v2");
    assert_eq!(rep_v2["redacted_count"], 2);

    let decoded_v2 = TapeArchive::decode(&fs::read(&out_v2_tape).unwrap()).unwrap();
    let v2_json = serde_json::to_string(&decoded_v2).unwrap();
    assert!(!v2_json.contains("sk-proj-123456"));
    assert!(!v2_json.contains("sk-proj-654321"));
    assert!(decoded_v2.events.iter().any(|entry| matches!(
        &entry.event,
        CoreEvent::StreamChunk { channel: StreamChannel::Stderr, data }
        if data.contains("<DTP:REDACTED:API_KEY:")
    )));
    assert!(v2_json.contains("<DTP:REDACTED:API_KEY:"));
    assert!(v2_json.contains("checkpoint-1"));

    // 2. Asciicast v3 with comment line, delta timestamps, and non-zero "x" exit event!
    let cast_v3 = concat!(
        "# asciicast v3 recording\n",
        "{\"version\":3,\"term\":{\"cols\":120,\"rows\":32},\"timestamp\":1764000100}\n",
        "[0.15, \"o\", \"Connecting postgres://svc:Sup3rS3cr3t!@db.local:5432/app\\r\\n\"]\n",
        "[0.35, \"x\", \"42\"]\n"
    );
    let cast_v3_path = dir.path().join("demo_v3.cast");
    let out_v3_tape = dir.path().join("demo_v3.tape");
    fs::write(&cast_v3_path, cast_v3).unwrap();

    let imp_v3 = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "import",
            cast_v3_path.to_str().unwrap(),
            "--json",
            "--out",
            out_v3_tape.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(imp_v3.status.success());
    let rep_v3: Value = serde_json::from_slice(&imp_v3.stdout).unwrap();
    assert_eq!(rep_v3["source_format"], "asciicast-v3");
    let decoded_v3 = TapeArchive::decode(&fs::read(&out_v3_tape).unwrap()).unwrap();
    assert!(decoded_v3
        .events
        .iter()
        .any(|e| matches!(e.event, CoreEvent::SpanEnd { exit_code: 42, .. })));
    assert!(!serde_json::to_string(&decoded_v3)
        .unwrap()
        .contains("Sup3rS3cr3t!"));

    // 3. Export a tape containing split OSC 52 clipboard hijack to `--format asciicast`,
    // verifying OSC 52 is stripped and the exported `.cast` re-imports cleanly!
    let osc_manifest = TapeManifest {
        spec_version: "0.1.0".into(),
        session_id: "osc-cast-test".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        shell: "zsh".into(),
        qos_mode: QosMode::Lossless,
        export_profile: ExportProfile::Full,
        extensions: vec![],
        redaction: RedactionAttestation {
            ruleset_version: "dtp-scrub-0.1".into(),
            redacted_count: 0,
            local_map_excluded: true,
        },
    };
    let mut hlc = HlcTimestamp {
        physical_ms: 1_764_000_500_000,
        logical: 0,
        node_id: 1,
    };
    let osc_tape = TapeArchive::new(
        osc_manifest,
        vec![
            EventEnvelope {
                seq: 1,
                hlc,
                span_id: "sp_1".into(),
                parent_span_id: None,
                event: CoreEvent::SessionStart {
                    sanitized_cwd: ".".into(),
                    env_fingerprint: "test".into(),
                },
            },
            EventEnvelope {
                seq: 2,
                hlc: hlc.tick(1_764_000_500_100),
                span_id: "sp_1".into(),
                parent_span_id: None,
                event: CoreEvent::StreamChunk {
                    channel: StreamChannel::Stdout,
                    data: "safe-before\x1b]52;c;".into(),
                },
            },
            EventEnvelope {
                seq: 3,
                hlc: hlc.tick(1_764_000_500_250),
                span_id: "sp_1".into(),
                parent_span_id: None,
                event: CoreEvent::StreamChunk {
                    channel: StreamChannel::Stdout,
                    data: "cHduZWQ=\x07safe-after\r\n".into(),
                },
            },
            EventEnvelope {
                seq: 4,
                hlc: hlc.tick(1_764_000_500_300),
                span_id: "sp_1".into(),
                parent_span_id: None,
                event: CoreEvent::SessionEnd {
                    total_events: 4,
                    duration_ms: 300,
                },
            },
        ],
    )
    .unwrap();
    let osc_tape_path = dir.path().join("osc_source.tape");
    let exported_cast_path = dir.path().join("exported.cast");
    fs::write(&osc_tape_path, osc_tape.encode().unwrap()).unwrap();

    let exp = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "export",
            osc_tape_path.to_str().unwrap(),
            "--format",
            "asciicast",
            "--out",
            exported_cast_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "{}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let cast_text = fs::read_to_string(&exported_cast_path).unwrap();
    assert!(cast_text.contains("\"version\":2"));
    assert!(cast_text.contains("safe-before"));
    assert!(cast_text.contains("safe-after"));
    assert!(!cast_text.contains("]52;"));
    assert!(!cast_text.contains("cHduZWQ="));

    let roundtrip_tape = dir.path().join("roundtrip.tape");
    let reimp = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "import",
            exported_cast_path.to_str().unwrap(),
            "--out",
            roundtrip_tape.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(reimp.status.success());
    let rt_decoded = TapeArchive::decode(&fs::read(&roundtrip_tape).unwrap()).unwrap();
    let rt_json = serde_json::to_string(&rt_decoded).unwrap();
    assert!(rt_json.contains("safe-before"));
    assert!(rt_json.contains("safe-after"));
}

#[test]
fn import_otlp_traces_and_mcp_jsonl_produce_searchable_http_and_mcp_tapes() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Pretty-printed OpenTelemetry OTLP/JSON with HTTP 503 span, exception event, log record, and embedded secret!
    let otlp = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "checkout-worker" } },
                    { "key": "os.type", "value": { "stringValue": "linux" } },
                    { "key": "host.arch", "value": { "stringValue": "x86_64" } }
                ]
            },
            "scopeSpans": [{
                "spans": [{
                    "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                    "spanId": "00f067aa0ba902b7",
                    "parentSpanId": "",
                    "name": "POST /v1/payments",
                    "startTimeUnixNano": "1764001000100000000",
                    "endTimeUnixNano": "1764001000245000000",
                    "attributes": [
                        { "key": "http.request.method", "value": { "stringValue": "POST" } },
                        { "key": "url.full", "value": { "stringValue": "https://api.internal/v1/payments" } },
                        { "key": "http.response.status_code", "value": { "intValue": "503" } },
                        { "key": "auth.header", "value": { "stringValue": "Bearer secret_otel_bearer_token_999" } }
                    ],
                    "events": [{
                        "name": "exception",
                        "timeUnixNano": "1764001000220000000",
                        "attributes": [
                            { "key": "exception.message", "value": { "stringValue": "upstream gateway timeout" } }
                        ]
                    }],
                    "status": { "code": 2 }
                }]
            }]
        }],
        "resourceLogs": [{
            "scopeLogs": [{
                "logRecords": [{
                    "timeUnixNano": "1764001000230000000",
                    "spanId": "00f067aa0ba902b7",
                    "severityNumber": 17,
                    "body": { "stringValue": "payment failed for sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234" }
                }]
            }]
        }]
    });
    let otlp_path = dir.path().join("trace.otlp.json");
    let otlp_tape_path = dir.path().join("trace.tape");
    let db_path = dir.path().join("imported.db");
    fs::write(&otlp_path, serde_json::to_string_pretty(&otlp).unwrap()).unwrap();

    let imp_otlp = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "import",
            otlp_path.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
            "--json",
            "--out",
            otlp_tape_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        imp_otlp.status.success(),
        "{}",
        String::from_utf8_lossy(&imp_otlp.stderr)
    );
    let otlp_rep: Value = serde_json::from_slice(&imp_otlp.stdout).unwrap();
    assert_eq!(otlp_rep["source_format"], "otlp-json");
    assert!(otlp_rep["redacted_count"].as_u64().unwrap() >= 2);

    let otlp_archive = TapeArchive::decode(&fs::read(&otlp_tape_path).unwrap()).unwrap();
    assert!(otlp_archive
        .manifest
        .extensions
        .contains(&"ext.http.v1".to_string()));
    assert!(otlp_archive
        .manifest
        .extensions
        .contains(&"ext.otel.v1".to_string()));
    let otlp_str = serde_json::to_string(&otlp_archive).unwrap();
    assert!(!otlp_str.contains("secret_otel_bearer_token_999"));
    assert!(!otlp_str.contains("sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"));
    assert!(otlp_str.contains("<DTP:REDACTED:BEARER:"));
    assert!(otlp_str.contains("<DTP:REDACTED:ANTHROPIC_KEY:"));

    // Verify `devtape search --stream http` finds the imported OTLP HTTP 503 exchange!
    let search_http = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "search",
            "503",
            otlp_tape_path.to_str().unwrap(),
            "--stream",
            "http",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(search_http.status.success());
    let matches: Value = serde_json::from_slice(&search_http.stdout).unwrap();
    assert_eq!(matches.as_array().unwrap().len(), 1);

    // 2. Import standalone `mcp-jsonl` trace file into `.tape` and verify `--stream mcp` search!
    let mcp_line = json!({
        "hlc": { "physical_ms": 1764002000100u64, "logical": 0, "node_id": 3 },
        "redacted_count": 1,
        "event": {
            "type": "extension",
            "extension_id": "ext.mcp.v1",
            "event_name": "mcp_exchange",
            "payload": {
                "server": "fs-tools",
                "id": 1,
                "method": "tools/call",
                "tool_name": "read_env",
                "status": "ok",
                "is_error": false,
                "latency_ms": 9,
                "params": { "API_KEY": "glpat-1234567890abcdefghij" },
                "response": { "ok": true },
                "truncated": false
            }
        }
    });
    let mcp_jsonl_path = dir.path().join("mcp.jsonl");
    let mcp_tape_path = dir.path().join("mcp.tape");
    fs::write(&mcp_jsonl_path, format!("{mcp_line}\n")).unwrap();

    let imp_mcp = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "import",
            mcp_jsonl_path.to_str().unwrap(),
            "--json",
            "--out",
            mcp_tape_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(imp_mcp.status.success());
    let mcp_rep: Value = serde_json::from_slice(&imp_mcp.stdout).unwrap();
    assert_eq!(mcp_rep["source_format"], "mcp-jsonl");
    assert_eq!(mcp_rep["redacted_count"], 2); // 1 prior + 1 GITLAB_TOKEN scrubbed on import

    let mcp_archive = TapeArchive::decode(&fs::read(&mcp_tape_path).unwrap()).unwrap();
    let mcp_str = serde_json::to_string(&mcp_archive).unwrap();
    assert!(!mcp_str.contains("glpat-1234567890abcdefghij"));
    assert!(mcp_str.contains("<DTP:REDACTED:GITLAB_TOKEN:"));
}
