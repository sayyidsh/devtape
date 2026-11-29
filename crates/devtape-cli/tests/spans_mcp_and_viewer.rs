#![forbid(unsafe_code)]

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

fn call_mcp_tools(args: &[&str], requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut payloads = Vec::with_capacity(requests.len());
    for (idx, req) in requests.iter().enumerate() {
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": idx as u64 + 1,
            "method": "tools/call",
            "params": req,
        });
        writeln!(input, "{rpc}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["result"]["isError"], false, "MCP error: {resp}");
        let inner: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        payloads.push(inner);
    }
    drop(input);
    assert!(child.wait().unwrap().success());
    payloads
}

fn record_hooked_session(dir: &Path, db_path: &Path, tape_path: &Path) {
    let exe = env!("CARGO_BIN_EXE_devtape");
    let mut rec = Command::new(exe);
    rec.current_dir(dir).args([
        "record",
        "--shell-hooks",
        "--db",
        db_path.to_str().unwrap(),
        "--out",
        tape_path.to_str().unwrap(),
        "--",
    ]);

    if cfg!(windows) {
        let ps = r#"
$id1 = "$PID-1"
$b1 = Join-Path $env:DTP_SHELL_EVENTS_DIR $id1
[System.IO.File]::WriteAllText("$b1.cmd", "cargo check")
[System.IO.File]::WriteAllText("$b1.start", "1764020000.100`n")
[System.IO.File]::WriteAllText("$b1.done", "0`n1764020000.145`n")

$id2 = "$PID-2"
$b2 = Join-Path $env:DTP_SHELL_EVENTS_DIR $id2
[System.IO.File]::WriteAllText("$b2.cmd", "cargo test --test integration")
[System.IO.File]::WriteAllText("$b2.start", "1764020000.160`n")
[System.IO.File]::WriteAllText("$b2.done", "9`n1764020000.240`n")
exit 9
"#;
        fs::write(dir.join("hooked_spans.ps1"), ps).unwrap();
        rec.args([
            "powershell",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            "hooked_spans.ps1",
        ]);
    } else {
        let hook = Command::new(exe)
            .args(["shell-hook", "bash"])
            .output()
            .unwrap();
        assert!(hook.status.success());
        fs::write(dir.join("hook.bash"), &hook.stdout).unwrap();
        let runner = concat!(
            "source ./hook.bash\n",
            "_devtape_prompt_cmd\n",
            "printf 'check-ok\\n'\n",
            "_devtape_prompt_cmd\n",
            "sh -c 'exit 9'\n",
            "_devtape_prompt_cmd\n",
            "exit 9\n",
        );
        rec.args(["bash", "--noprofile", "--norc", "-c", runner]);
    }

    let out = rec.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(9),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hooked_session_and_otlp_import_expose_causal_span_dag_over_mcp_and_wal() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("spans.db");
    let hooked_tape = dir.path().join("hooked.tape");
    record_hooked_session(dir.path(), &db_path, &hooked_tape);

    // 1. Inspect hooked `.tape` via `devtape mcp --tape`
    let hooked_res = call_mcp_tools(
        &["mcp", "--tape", hooked_tape.to_str().unwrap()],
        &[
            json!({"name": "tape_get_spans", "arguments": {}}),
            json!({"name": "tape_get_spans", "arguments": {"failed_only": true}}),
        ],
    );
    let spans = hooked_res[0]["spans"].as_array().unwrap();
    assert!(
        spans.len() >= 3,
        "expected root span + >=2 child shell_command spans, got {spans:?}"
    );
    let root = &spans[0];
    assert_eq!(root["depth"], 0);
    assert_eq!(root["kind"], "command");
    assert_eq!(root["status"], "error");
    assert_eq!(root["exit_code"], 9);
    let root_id = root["span_id"].as_str().unwrap();
    let root_children = root["child_span_ids"].as_array().unwrap();
    assert!(root_children.len() >= 2);

    let child_spans: Vec<_> = spans
        .iter()
        .filter(|s| s["kind"] == "shell_command")
        .collect();
    assert!(child_spans.len() >= 2);
    for cs in &child_spans {
        assert_eq!(cs["depth"], 1);
        assert_eq!(cs["parent_span_id"], root_id);
    }
    assert!(child_spans
        .iter()
        .any(|s| s["status"] == "ok" && s["exit_code"] == 0));
    assert!(child_spans
        .iter()
        .any(|s| s["status"] == "error" && s["exit_code"] == 9));

    let failed_only = hooked_res[1]["spans"].as_array().unwrap();
    assert!(!failed_only.is_empty());
    assert!(failed_only
        .iter()
        .all(|s| s["exit_code"].as_i64().unwrap_or(0) != 0));

    // 2. Also verify `devtape mcp --live --db <db>` serves `tape_get_spans` from SQLite WAL!
    let live_res = call_mcp_tools(
        &["mcp", "--live", "--db", db_path.to_str().unwrap()],
        &[json!({"name": "tape_get_spans", "arguments": {}})],
    );
    assert_eq!(live_res[0]["spans"].as_array().unwrap().len(), spans.len());

    // 3. Import a 3-level OpenTelemetry trace (`depth` 0 -> 1 -> 2) with secret + OSC 52!
    let osc = "\x1b]52;c;c2VjcmV0\x07";
    let secret = "ghp_1234567890abcdefghijklmnopqrstuv";
    let otlp_json = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "checkout-api"}},
                    {"key": "os.type", "value": {"stringValue": "linux"}}
                ]
            },
            "scopeSpans": [{
                "spans": [
                    {
                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                        "spanId": "sp-api-root",
                        "parentSpanId": "",
                        "name": format!("POST /checkout{osc}"),
                        "startTimeUnixNano": "1764021000000000000",
                        "endTimeUnixNano": "1764021000120000000",
                        "status": {"code": 2},
                        "attributes": [
                            {"key": "http.request.method", "value": {"stringValue": "POST"}},
                            {"key": "http.response.status_code", "value": {"intValue": 503}}
                        ]
                    },
                    {
                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                        "spanId": "sp-db-child",
                        "parentSpanId": "sp-api-root",
                        "name": "SELECT orders",
                        "startTimeUnixNano": "1764021000010000000",
                        "endTimeUnixNano": "1764021000035000000",
                        "status": {"code": 1},
                        "attributes": [
                            {"key": "db.system", "value": {"stringValue": "postgresql"}}
                        ]
                    },
                    {
                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                        "spanId": "sp-upstream-grandchild",
                        "parentSpanId": "sp-db-child",
                        "name": "POST https://api.stripe.test/v1/tokens",
                        "startTimeUnixNano": "1764021000040000000",
                        "endTimeUnixNano": "1764021000110000000",
                        "status": {"code": 2},
                        "attributes": [
                            {"key": "http.request.method", "value": {"stringValue": "POST"}},
                            {"key": "http.response.status_code", "value": {"intValue": 503}},
                            {"key": "auth.preview", "value": {"stringValue": format!("token={secret}{osc}")}}
                        ]
                    }
                ]
            }]
        }]
    });
    let otlp_in = dir.path().join("trace.otlp.json");
    let otlp_tape = dir.path().join("trace.tape");
    let html_out = dir.path().join("trace.html");
    fs::write(&otlp_in, serde_json::to_vec_pretty(&otlp_json).unwrap()).unwrap();

    let imp = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "import",
            otlp_in.to_str().unwrap(),
            "--format",
            "otlp",
            "--out",
            otlp_tape.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "{}",
        String::from_utf8_lossy(&imp.stderr)
    );

    let otlp_mcp = call_mcp_tools(
        &["mcp", "--tape", otlp_tape.to_str().unwrap()],
        &[
            json!({"name": "tape_get_spans", "arguments": {}}),
            json!({"name": "tape_get_spans", "arguments": {"failed_only": true}}),
        ],
    );
    let dumped = serde_json::to_string(&otlp_mcp).unwrap();
    assert!(!dumped.contains(secret));
    assert!(!dumped.contains("c2VjcmV0"));
    assert!(dumped.contains("<DTP:REDACTED:GITHUB_TOKEN:"));

    let otlp_spans = otlp_mcp[0]["spans"].as_array().unwrap();
    assert_eq!(otlp_spans.len(), 3);
    assert_eq!(otlp_spans[0]["span_id"], "sp-api-root");
    assert_eq!(otlp_spans[0]["depth"], 0);
    assert_eq!(otlp_spans[0]["label"], "POST /checkout");
    assert_eq!(otlp_spans[0]["child_span_ids"], json!(["sp-db-child"]));

    assert_eq!(otlp_spans[1]["span_id"], "sp-db-child");
    assert_eq!(otlp_spans[1]["depth"], 1);
    assert_eq!(otlp_spans[1]["status"], "ok");
    assert_eq!(otlp_spans[1]["otel_attributes"]["db.system"], "postgresql");
    assert_eq!(
        otlp_spans[1]["child_span_ids"],
        json!(["sp-upstream-grandchild"])
    );

    assert_eq!(otlp_spans[2]["span_id"], "sp-upstream-grandchild");
    assert_eq!(otlp_spans[2]["depth"], 2);
    assert_eq!(otlp_spans[2]["status"], "error");
    assert_eq!(otlp_spans[2]["duration_ms"], 70);

    let otlp_failed = otlp_mcp[1]["spans"].as_array().unwrap();
    assert_eq!(otlp_failed.len(), 2);
    assert_eq!(otlp_failed[0]["span_id"], "sp-api-root");
    assert_eq!(otlp_failed[1]["span_id"], "sp-upstream-grandchild");
    assert_eq!(otlp_failed[1]["depth"], 2);

    // 4. Export standalone Viewer v2 HTML and verify Spans tab + runtime `buildSpans()` behavior!
    let exp = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "export",
            otlp_tape.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            html_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "{}",
        String::from_utf8_lossy(&exp.stderr)
    );

    let html = fs::read_to_string(&html_out).unwrap();
    assert!(!html.contains("innerHTML"));
    assert!(!html.contains(secret));
    assert!(!html.contains("c2VjcmV0"));
    assert!(html.contains(">Spans</button>"));
    assert!(html.contains(">OTel</button>"));
    assert!(html.contains("tab === 'Spans'"));
    assert!(html.contains("ext.otel.v1"));

    let (_, after_embedded) = html
        .split_once("<script id=\"devtape-embedded-tape\" type=\"application/json\">")
        .unwrap();
    let (embedded_json, after_close) = after_embedded.split_once("</script><script>").unwrap();
    let (viewer_js, _) = after_close.split_once("</script></body></html>").unwrap();

    let js_syntax_path = dir.path().join("viewer_syntax.mjs");
    fs::write(&js_syntax_path, viewer_js).unwrap();
    if let Ok(node_check) = Command::new("node")
        .arg("--check")
        .arg(&js_syntax_path)
        .output()
    {
        assert!(
            node_check.status.success(),
            "Viewer JS syntax error: {}",
            String::from_utf8_lossy(&node_check.stderr)
        );

        // Also execute `buildSpans` from Viewer JS in a minimal stub DOM harness if Node is installed!
        let harness = format!(
            r#"
import assert from 'node:assert/strict';
const makeEl = () => ({{
  textContent: '', value: '', hidden: false, style: {{}}, classList: {{ add(){{}}, remove(){{}} }},
  setAttribute(){{}}, addEventListener(){{}}, appendChild(){{}}, replaceChildren(){{}}, focus(){{}},
  scrollIntoView(){{}}, querySelectorAll: () => []
}});
const els = new Map();
globalThis.location = {{ protocol: 'file:' }};
globalThis.document = {{
  getElementById: id => {{ if (!els.has(id)) els.set(id, makeEl()); return els.get(id); }},
  createElement: () => makeEl()
}};
document.getElementById('devtape-embedded-tape').textContent = {embedded_json_literal};
{viewer_js}
const built = buildSpans(archive.events);
assert.equal(built.length, 3);
assert.equal(built[0].span_id, 'sp-api-root');
assert.equal(built[0].depth, 0);
assert.equal(built[1].span_id, 'sp-db-child');
assert.equal(built[1].depth, 1);
assert.equal(built[1].otel_attributes['db.system'], 'postgresql');
assert.equal(built[2].span_id, 'sp-upstream-grandchild');
assert.equal(built[2].depth, 2);
const sampleBuilt = buildSpans(SAMPLE_TAPE.events);
assert.equal(sampleBuilt.length, 2);
assert.equal(sampleBuilt[0].depth, 0);
assert.equal(sampleBuilt[1].depth, 1);
assert.equal(sampleBuilt[1].otel_attributes['http.response.status_code'], 502);
"#,
            embedded_json_literal = serde_json::to_string(embedded_json).unwrap(),
            viewer_js = viewer_js,
        );
        let harness_path = dir.path().join("viewer_harness.mjs");
        fs::write(&harness_path, harness).unwrap();
        let harness_run = Command::new("node").arg(&harness_path).output().unwrap();
        assert!(
            harness_run.status.success(),
            "Viewer JS runtime harness failed: {}",
            String::from_utf8_lossy(&harness_run.stderr)
        );
    }
}
