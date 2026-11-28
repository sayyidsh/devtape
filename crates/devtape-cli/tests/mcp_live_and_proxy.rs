#![forbid(unsafe_code)]

use dtp_codec::{CoreEvent, TapeArchive};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn live_mcp_server_inspects_active_wal_session_before_exit_and_strips_split_osc52() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("live_mcp.db");
    let tape = dir.path().join("live_mcp.tape");

    let osc_part1 = "c2VjcmV0 ".repeat(25);
    let pad_b = "trailing ".repeat(25);
    let script = if cfg!(windows) {
        format!(
            "[Console]::Out.Write('live-mcp-ready ' + [char]27 + ']52;c;{osc_part1}'); [Console]::Out.Flush(); Start-Sleep -Milliseconds 500; [Console]::Out.Write('c2VjcmV0' + [char]7 + 'after-osc' + [char]10 + '{pad_b}' + [char]10); [Console]::Out.Flush(); Start-Sleep -Seconds 3"
        )
    } else {
        format!(
            "printf 'live-mcp-ready \\033]52;c;{osc_part1}'; sleep 1; printf 'c2VjcmV0\\007after-osc\\n{pad_b}\\n'; sleep 3"
        )
    };

    let mut cmd_args = vec![
        "record".to_string(),
        "--db".to_string(),
        db.to_str().unwrap().to_string(),
        "--out".to_string(),
        tape.to_str().unwrap().to_string(),
        "--".to_string(),
    ];
    if cfg!(windows) {
        std::fs::write(dir.path().join("live_mcp_child.ps1"), script).unwrap();
        cmd_args.extend(
            [
                "powershell",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "live_mcp_child.ps1",
            ]
            .map(String::from),
        );
    } else {
        cmd_args.extend(["sh".into(), "-c".into(), script]);
    }

    let mut recorder = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(&cmd_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Spawn `devtape mcp --live --db <db>` while the recording is actively running.
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(["mcp", "--live", "--db", db.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let mut call_tool = |id: u64, name: &str, arguments: Value| -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        writeln!(mcp_in, "{req}").unwrap();
        mcp_in.flush().unwrap();
        let mut line = String::new();
        mcp_out.read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        if let Some(text) = resp
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
        {
            serde_json::from_str(text).unwrap()
        } else {
            resp
        }
    };

    // Wait until both StreamChunks (including `after-osc`) are committed to SQLite WAL while child is still alive.
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut req_id = 1u64;
    let (active_id, search_payload) = loop {
        assert!(
            recorder.try_wait().unwrap().is_none(),
            "recorder exited before live MCP client observed active chunks"
        );
        let list = call_tool(req_id, "sessions_list", json!({}));
        req_id += 1;
        if let Some(first) = list
            .get("sessions")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            if first["status"] == "active" {
                let sid = first["session_id"].as_str().unwrap().to_string();
                let search = call_tool(
                    req_id,
                    "tape_search_logs",
                    json!({ "session_id": sid, "query": "after-osc" }),
                );
                req_id += 1;
                if search
                    .get("matches")
                    .and_then(Value::as_array)
                    .is_some_and(|m| !m.is_empty())
                {
                    break (sid, search);
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "live MCP server did not observe active output before timeout"
        );
        std::thread::sleep(Duration::from_millis(60));
    };

    // Verify `recorder` is STILL running right now and `tape_summary` reports `"status": "active"`.
    assert!(recorder.try_wait().unwrap().is_none());
    let summary = call_tool(req_id, "tape_summary", json!({ "session_id": active_id }));
    assert_eq!(summary["status"], "active");

    // Prove the split OSC 52 payload (`c2VjcmV0`) was stripped across WAL StreamChunk boundaries!
    let all_logs = call_tool(
        req_id + 1,
        "tape_search_logs",
        json!({ "session_id": active_id, "query": "live-mcp-ready" }),
    );
    let serialized_matches = format!("{search_payload} {all_logs}");
    assert!(
        !serialized_matches.contains("c2VjcmV0"),
        "split OSC 52 payload leaked through live MCP server: {serialized_matches}"
    );

    drop(mcp_in);
    assert!(mcp.wait().unwrap().success());
    assert!(recorder.wait().unwrap().success());
}

#[test]
fn record_mcp_captures_real_mcp_proxy_tool_calls_with_redaction_and_search() {
    let dir = tempfile::tempdir().unwrap();
    let seed_tape = dir.path().join("seed.tape");
    let recorded_tape = dir.path().join("with_mcp.tape");
    let db = dir.path().join("mcp_record.db");

    // Create a real seed `.tape` via `devtape demo-tape`.
    let demo = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(["demo-tape", "--out", seed_tape.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(demo.status.success());

    // Prepare JSON-RPC requests containing a GitHub secret token in arguments.
    let secret = "ghp_Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4";
    let requests_file = dir.path().join("mcp_requests.jsonl");
    let reqs = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tape_search_logs","arguments":{"query":secret}}}),
    );
    std::fs::write(&requests_file, reqs).unwrap();

    let exe = env!("CARGO_BIN_EXE_devtape");
    let mut record_args = vec![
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
            "Get-Content -Raw '{}' | & '{}' mcp-proxy --name seed-inspector -- '{}' mcp --tape '{}'",
            requests_file.display(),
            exe,
            exe,
            seed_tape.display()
        );
        std::fs::write(dir.path().join("run_proxy.ps1"), ps).unwrap();
        record_args.extend(
            [
                "powershell",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "run_proxy.ps1",
            ]
            .map(String::from),
        );
    } else {
        let sh = format!(
            "'{}' mcp-proxy --name seed-inspector -- '{}' mcp --tape '{}' < '{}'",
            exe,
            exe,
            seed_tape.display(),
            requests_file.display()
        );
        record_args.extend(["sh".into(), "-c".into(), sh]);
    }

    let run = Command::new(exe)
        .current_dir(dir.path())
        .args(&record_args)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "record --mcp failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let raw_bytes = std::fs::read(&recorded_tape).unwrap();
    let archive = TapeArchive::decode(&raw_bytes).unwrap();
    assert!(archive
        .manifest
        .extensions
        .iter()
        .any(|ext| ext == "ext.mcp.v1"));
    assert!(archive.manifest.redaction.redacted_count >= 1);

    let mcp_events: Vec<_> = archive
        .events
        .iter()
        .filter(|e| {
            matches!(
                &e.event,
                CoreEvent::Extension { extension_id, .. } if extension_id == "ext.mcp.v1"
            )
        })
        .collect();
    assert!(
        mcp_events.len() >= 3,
        "expected initialize + notification + tools/call ext.mcp.v1 events, got {}",
        mcp_events.len()
    );
    let dumped = serde_json::to_string(&mcp_events).unwrap();
    assert!(
        !dumped.contains(secret),
        "raw secret leaked into ext.mcp.v1 payload: {dumped}"
    );
    assert!(dumped.contains("<DTP:REDACTED:GITHUB_TOKEN:"));
    assert!(dumped.contains("seed-inspector"));
    assert!(dumped.contains("tape_search_logs"));

    // Verify `devtape search --stream mcp` finds the captured MCP tool exchange!
    let search_out = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "search",
            "tape_search_logs",
            recorded_tape.to_str().unwrap(),
            "--stream",
            "mcp",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(search_out.status.success());
    let matches: Value = serde_json::from_slice(&search_out.stdout).unwrap();
    assert!(!matches.as_array().unwrap().is_empty());
}
