#![forbid(unsafe_code)]

use dtp_codec::TapeArchive;
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn devtape_toml_auto_discovers_and_redacts_split_custom_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let config_toml = r#"
# Custom organization redaction rules
[[redact]]
kind = "corp_token"
pattern = '\bCORP_[0-9A-Z]{16}\b'
"#;
    std::fs::write(dir.path().join(".devtape.toml"), config_toml).unwrap();

    // 1. Verify `devtape scrub-check` auto-discovers `.devtape.toml` from cwd.
    let mut scrub_child = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .arg("scrub-check")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    scrub_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"auth=CORP_1234ABCD5678EFGH and sk-proj-1234567890abcdefghijklmno\n")
        .unwrap();
    let scrub_out = scrub_child.wait_with_output().unwrap();
    assert!(scrub_out.status.success());
    let stdout = String::from_utf8_lossy(&scrub_out.stdout);
    let stderr = String::from_utf8_lossy(&scrub_out.stderr);
    assert!(!stdout.contains("CORP_1234ABCD5678EFGH"));
    assert!(stdout.contains("<DTP:REDACTED:CORP_TOKEN:"));
    assert!(stdout.contains("<DTP:REDACTED:API_KEY:"));
    assert!(stderr.contains("ruleset=dtp-scrub-0.1+custom:"));

    // 2. Verify `devtape record` auto-discovers `.devtape.toml` and scrubs a split custom token across PTY chunks.
    let tape = dir.path().join("custom.tape");
    let db = dir.path().join("custom.db");
    let script = if cfg!(windows) {
        "[Console]::Out.Write('token=CORP_AAAA1111'); [Console]::Out.Flush(); Start-Sleep -Milliseconds 120; [Console]::Out.Write('BBBB2222 done' + [char]10)"
    } else {
        "printf 'token=CORP_AAAA1111'; sleep 0.12; printf 'BBBB2222 done\\n'"
    };
    let mut record_args = vec![
        "record".to_string(),
        "--db".to_string(),
        db.to_str().unwrap().to_string(),
        "--out".to_string(),
        tape.to_str().unwrap().to_string(),
        "--".to_string(),
    ];
    if cfg!(windows) {
        std::fs::write(dir.path().join("emit_corp.ps1"), script).unwrap();
        record_args.extend(
            [
                "powershell",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "emit_corp.ps1",
            ]
            .map(String::from),
        );
    } else {
        record_args.extend(["sh".into(), "-c".into(), script.into()]);
    }

    let rec = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(&record_args)
        .output()
        .unwrap();
    assert!(rec.status.success());

    let archive = TapeArchive::decode(&std::fs::read(&tape).unwrap()).unwrap();
    assert!(archive
        .manifest
        .redaction
        .ruleset_version
        .starts_with("dtp-scrub-0.1+custom:"));
    assert!(archive.manifest.redaction.redacted_count >= 1);
    let archive_json = serde_json::to_string(&archive).unwrap();
    assert!(!archive_json.contains("CORP_AAAA1111BBBB2222"));
    assert!(archive_json.contains("<DTP:REDACTED:CORP_TOKEN:"));

    // 3. Verify `devtape export --config <extra.toml>` applies an explicit second custom rule on export.
    let extra_cfg = dir.path().join("extra.toml");
    std::fs::write(
        &extra_cfg,
        "[[redact]]\nkind = 'DONE_WORD'\npattern = '\\bdone\\b'\n",
    )
    .unwrap();
    let exported_tape = dir.path().join("exported.tape");
    let exp = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "export",
            &archive.manifest.session_id,
            "--db",
            db.to_str().unwrap(),
            "--config",
            extra_cfg.to_str().unwrap(),
            "--out",
            exported_tape.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp.status.success());
    let exported = TapeArchive::decode(&std::fs::read(&exported_tape).unwrap()).unwrap();
    let exported_json = serde_json::to_string(&exported).unwrap();
    assert!(exported_json.contains("<DTP:REDACTED:DONE_WORD:"));
}

#[test]
fn devtape_gc_prunes_completed_sessions_while_protecting_active_recording() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("gc.db");
    let exe = env!("CARGO_BIN_EXE_devtape");

    // Record 2 quick completed sessions first.
    for idx in 1..=2 {
        let tape = dir.path().join(format!("done_{idx}.tape"));
        let mut args = vec![
            "record".to_string(),
            "--db".to_string(),
            db.to_str().unwrap().to_string(),
            "--out".to_string(),
            tape.to_str().unwrap().to_string(),
            "--".to_string(),
        ];
        if cfg!(windows) {
            args.extend(["cmd.exe", "/C", "echo completed"].map(String::from));
        } else {
            args.extend(["sh", "-c", "printf completed"].map(String::from));
        }
        let out = Command::new(exe)
            .current_dir(dir.path())
            .args(&args)
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    // Launch a 3rd long-running ACTIVE recording against the same SQLite WAL database.
    let live_tape = dir.path().join("live_active.tape");
    let mut live_args = vec![
        "record".to_string(),
        "--db".to_string(),
        db.to_str().unwrap().to_string(),
        "--out".to_string(),
        live_tape.to_str().unwrap().to_string(),
        "--".to_string(),
    ];
    if cfg!(windows) {
        std::fs::write(
            dir.path().join("sleep_active.ps1"),
            "[Console]::Out.WriteLine('active'); Start-Sleep -Seconds 3",
        )
        .unwrap();
        live_args.extend(
            [
                "powershell",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "sleep_active.ps1",
            ]
            .map(String::from),
        );
    } else {
        live_args.extend(["sh", "-c", "printf 'active\\n'; sleep 3"].map(String::from));
    }
    let mut active_rec = Command::new(exe)
        .current_dir(dir.path())
        .args(&live_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait until `devtape ps` confirms the 3rd session is actively registered in SQLite WAL.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let ps = Command::new(exe)
            .current_dir(dir.path())
            .args(["ps", "--db", db.to_str().unwrap(), "--json"])
            .output()
            .unwrap();
        if ps.status.success() {
            let arr: Value = serde_json::from_slice(&ps.stdout).unwrap();
            if arr.as_array().is_some_and(|a| !a.is_empty()) {
                break;
            }
        }
        assert!(Instant::now() < deadline, "active recording did not appear");
        std::thread::sleep(Duration::from_millis(50));
    }

    // 1. Dry-run GC with `--max-sessions 1`: must report 2 would-be pruned and 1 protected active, without deleting.
    let dry = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "gc",
            "--db",
            db.to_str().unwrap(),
            "--max-sessions",
            "1",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_report: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_report["dry_run"], true);
    assert_eq!(dry_report["scanned_sessions"], 3);
    assert_eq!(dry_report["protected_active_sessions"], 1);
    assert_eq!(
        dry_report["pruned_session_ids"].as_array().unwrap().len(),
        2
    );

    // 2. Live GC even with `--max-sessions 0` while recording is STILL active:
    //    must prune the 2 completed sessions and strictly protect the 1 active session!
    assert!(active_rec.try_wait().unwrap().is_none());
    let live_gc = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "gc",
            "--db",
            db.to_str().unwrap(),
            "--max-sessions",
            "0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(live_gc.status.success());
    let live_report: Value = serde_json::from_slice(&live_gc.stdout).unwrap();
    assert_eq!(live_report["protected_active_sessions"], 1);
    assert_eq!(
        live_report["pruned_session_ids"].as_array().unwrap().len(),
        2
    );
    assert_eq!(live_report["remaining_sessions"], 1);

    // Ensure the active recording completes cleanly and writes a valid `.tape`.
    assert!(active_rec.wait().unwrap().success());
    let final_archive = TapeArchive::decode(&std::fs::read(&live_tape).unwrap()).unwrap();
    assert!(!final_archive.events.is_empty());

    // 3. Now that no active session remains, `devtape gc --max-age 0ms --vacuum --json` prunes the last session and vacuums.
    std::thread::sleep(Duration::from_millis(10));
    let vac_gc = Command::new(exe)
        .current_dir(dir.path())
        .args([
            "gc",
            "--db",
            db.to_str().unwrap(),
            "--max-age",
            "0ms",
            "--vacuum",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(vac_gc.status.success());
    let vac_report: Value = serde_json::from_slice(&vac_gc.stdout).unwrap();
    assert_eq!(vac_report["protected_active_sessions"], 0);
    assert_eq!(vac_report["remaining_sessions"], 0);
    assert_eq!(vac_report["vacuumed"], true);
}
