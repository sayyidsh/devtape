#![forbid(unsafe_code)]

use dtp_codec::{
    CoreEvent, EventEnvelope, ExportProfile, HlcTimestamp, QosMode, RedactionAttestation,
    StreamChannel, TapeArchive, TapeManifest,
};
use serde_json::json;
use std::process::Command;
use std::time::Instant;

#[test]
fn replay_is_strictly_read_only_sanitizes_split_osc_and_honors_pacing_and_filters() {
    let dir = tempfile::tempdir().unwrap();
    let canary = dir.path().join("must_never_exist.txt");
    let dangerous_cmd = format!("echo pwned > {}", canary.display());

    let events = vec![
        EventEnvelope {
            seq: 1,
            hlc: HlcTimestamp {
                physical_ms: 1_000,
                logical: 0,
                node_id: 1,
            },
            span_id: "span-main".into(),
            parent_span_id: None,
            event: CoreEvent::SpanStart {
                kind: "command".into(),
                label: format!("{dangerous_cmd}\x1b]0;hijack-title\x07"),
            },
        },
        EventEnvelope {
            seq: 2,
            hlc: HlcTimestamp {
                physical_ms: 1_020,
                logical: 0,
                node_id: 1,
            },
            span_id: "span-main".into(),
            parent_span_id: None,
            event: CoreEvent::StreamChunk {
                channel: StreamChannel::Stdout,
                data: "step-one \x1b]52;c;c2Vj".into(),
            },
        },
        EventEnvelope {
            seq: 3,
            hlc: HlcTimestamp {
                physical_ms: 1_260,
                logical: 0,
                node_id: 1,
            },
            span_id: "span-main".into(),
            parent_span_id: None,
            event: CoreEvent::StreamChunk {
                channel: StreamChannel::Stdout,
                data: "cmV0\x07step-two\n".into(),
            },
        },
        EventEnvelope {
            seq: 4,
            hlc: HlcTimestamp {
                physical_ms: 1_280,
                logical: 0,
                node_id: 3,
            },
            span_id: "span-main".into(),
            parent_span_id: None,
            event: CoreEvent::Extension {
                extension_id: "ext.mcp.v1".into(),
                event_name: "mcp_exchange".into(),
                payload: json!({
                    "server": "agent-tools",
                    "id": 1,
                    "method": "tools/call",
                    "tool_name": "run_Audit",
                    "status": "ok",
                    "is_error": false,
                    "latency_ms": 12
                }),
            },
        },
        EventEnvelope {
            seq: 5,
            hlc: HlcTimestamp {
                physical_ms: 1_300,
                logical: 0,
                node_id: 2,
            },
            span_id: "span-other".into(),
            parent_span_id: Some("span-main".into()),
            event: CoreEvent::StreamChunk {
                channel: StreamChannel::Stdout,
                data: "isolated-subspan\n".into(),
            },
        },
        EventEnvelope {
            seq: 6,
            hlc: HlcTimestamp {
                physical_ms: 1_320,
                logical: 0,
                node_id: 1,
            },
            span_id: "span-main".into(),
            parent_span_id: None,
            event: CoreEvent::SpanEnd {
                exit_code: 0,
                duration_ms: 320,
            },
        },
    ];

    let manifest = TapeManifest {
        spec_version: "0.1.0".into(),
        session_id: "sess_replay_safety".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        shell: "sh".into(),
        qos_mode: QosMode::ZeroStall,
        export_profile: ExportProfile::Full,
        extensions: vec!["ext.mcp.v1".into()],
        redaction: RedactionAttestation {
            ruleset_version: "dtp-scrub-0.1".into(),
            redacted_count: 0,
            local_map_excluded: true,
        },
    };
    let archive = TapeArchive::new(manifest, events).unwrap();
    let tape_path = dir.path().join("replay.tape");
    std::fs::write(&tape_path, archive.encode().unwrap()).unwrap();

    let exe = env!("CARGO_BIN_EXE_devtape");

    // 1. Instant replay with `--no-wait --headers`: must NEVER execute `dangerous_cmd` or leak OSC 52 / OSC 0.
    let instant = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "replay",
            tape_path.to_str().unwrap(),
            "--no-wait",
            "--headers",
        ])
        .output()
        .unwrap();
    assert!(instant.status.success());
    assert!(
        !canary.exists(),
        "RFC-0001 §6.4 violation: replay executed a recorded command!"
    );

    let stdout = String::from_utf8_lossy(&instant.stdout);
    let stderr = String::from_utf8_lossy(&instant.stderr);
    assert_eq!(stdout, "step-one step-two\nisolated-subspan\n");
    assert!(!stdout.contains("c2VjcmV0"));
    assert!(!stderr.contains("hijack-title"));
    assert!(stderr.contains("[devtape:span_start]"));
    assert!(stderr.contains("[devtape:mcp] agent-tools tools/call(run_Audit) -> ok"));
    assert!(stderr.contains("[devtape:span_end] exit_code=0"));

    // 2. Span-filtered replay (`--span span-other`) must emit only that span's output.
    let subspan = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "replay",
            tape_path.to_str().unwrap(),
            "--no-wait",
            "--span",
            "span-other",
        ])
        .output()
        .unwrap();
    assert!(subspan.status.success());
    assert_eq!(
        String::from_utf8_lossy(&subspan.stdout),
        "isolated-subspan\n"
    );

    // 3. Paced replay (`--speed 4.0` over ~300 ms HLC span -> ~75 ms wall time) & invalid `--speed 0` rejection.
    let started = Instant::now();
    let paced = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "replay",
            tape_path.to_str().unwrap(),
            "--speed",
            "4.0",
            "--span",
            "span-main",
        ])
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    assert!(paced.status.success());
    assert!(
        elapsed.as_millis() >= 40,
        "expected HLC-paced sleep >= 40ms at 4x speed, got {}ms",
        elapsed.as_millis()
    );

    let bad_speed = Command::new(exe)
        .current_dir(dir.path())
        .args(["replay", tape_path.to_str().unwrap(), "--speed", "0"])
        .output()
        .unwrap();
    assert!(!bad_speed.status.success());
}

#[test]
fn record_mcp_session_replays_from_wal_id_and_exports_viewer_v2_with_mcp_tab() {
    let dir = tempfile::tempdir().unwrap();
    let exe = env!("CARGO_BIN_EXE_devtape");
    let seed_tape = dir.path().join("seed.tape");
    let recorded_tape = dir.path().join("mcp_session.tape");
    let html_report = dir.path().join("mcp_report.html");
    let db = dir.path().join("wal.db");

    assert!(Command::new(exe)
        .current_dir(dir.path())
        .args(["demo-tape", "--out", seed_tape.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());

    let reqs_file = dir.path().join("reqs.jsonl");
    std::fs::write(
        &reqs_file,
        format!(
            "{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tape_summary","arguments":{}}}),
        ),
    )
    .unwrap();

    let mut rec_args = vec![
        "record".to_string(),
        "--mcp".to_string(),
        "--db".to_string(),
        db.to_str().unwrap().to_string(),
        "--out".to_string(),
        recorded_tape.to_str().unwrap().to_string(),
        "--".to_string(),
    ];
    if cfg!(windows) {
        let ps = format!(
            "[Console]::Out.WriteLine('mcp-run-ok'); Get-Content -Raw '{}' | & '{}' mcp-proxy --name viewer-mcp -- '{}' mcp --tape '{}'",
            reqs_file.display(),
            exe,
            exe,
            seed_tape.display()
        );
        std::fs::write(dir.path().join("run_mcp.ps1"), ps).unwrap();
        rec_args.extend(
            [
                "powershell",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "run_mcp.ps1",
            ]
            .map(String::from),
        );
    } else {
        let sh = format!(
            "printf 'mcp-run-ok\\n'; '{}' mcp-proxy --name viewer-mcp -- '{}' mcp --tape '{}' < '{}' >/dev/null",
            exe,
            exe,
            seed_tape.display(),
            reqs_file.display()
        );
        rec_args.extend(["sh".into(), "-c".into(), sh]);
    }

    let rec = Command::new(exe)
        .current_dir(dir.path())
        .args(&rec_args)
        .output()
        .unwrap();
    assert!(rec.status.success());

    let archive = TapeArchive::decode(&std::fs::read(&recorded_tape).unwrap()).unwrap();
    let session_id = &archive.manifest.session_id;

    // 1. Replay directly by stored SQLite WAL `<session_id>` with `--headers`.
    let replay_wal = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "replay",
            session_id,
            "--db",
            db.to_str().unwrap(),
            "--no-wait",
            "--headers",
        ])
        .output()
        .unwrap();
    assert!(replay_wal.status.success());
    assert!(String::from_utf8_lossy(&replay_wal.stdout).contains("mcp-run-ok"));
    assert!(String::from_utf8_lossy(&replay_wal.stderr)
        .contains("[devtape:mcp] viewer-mcp tools/call(tape_summary) -> ok"));

    // 2. Export standalone HTML report and verify Viewer v2 MCP tab + valid inline JavaScript syntax!
    let exp = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "export",
            session_id,
            "--db",
            db.to_str().unwrap(),
            "--profile",
            "full",
            "--format",
            "html",
            "--out",
            html_report.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp.status.success());

    let html = std::fs::read_to_string(&html_report).unwrap();
    assert!(!html.contains("innerHTML"));
    assert!(html.contains(">MCP</button>"));
    assert!(html.contains("tab === 'MCP'"));
    assert!(html.contains("viewer-mcp"));
    assert!(html.contains("tape_summary"));

    // Extract the viewer's executable `<script>` block and syntax-check it with Node if available.
    let (_, after_embedded) = html
        .split_once("<script id=\"devtape-embedded-tape\" type=\"application/json\">")
        .unwrap();
    let (_, after_close) = after_embedded.split_once("</script><script>").unwrap();
    let (viewer_js, _) = after_close.split_once("</script></body></html>").unwrap();
    let js_path = dir.path().join("viewer_check.mjs");
    std::fs::write(&js_path, viewer_js).unwrap();
    if let Ok(node_check) = Command::new("node").arg("--check").arg(&js_path).output() {
        assert!(
            node_check.status.success(),
            "Viewer JS syntax error: {}",
            String::from_utf8_lossy(&node_check.stderr)
        );
    }
}
