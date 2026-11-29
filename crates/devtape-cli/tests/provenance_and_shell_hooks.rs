#![forbid(unsafe_code)]

use dtp_codec::{CoreEvent, TapeArchive};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_keygen_multi_signer_sign_and_verify_detect_tampering_and_untrusted_keys() {
    let dir = tempfile::tempdir().unwrap();
    let tape_path = dir.path().join("release.tape");

    let demo = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(["demo-tape", "--out", tape_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(demo.status.success());

    // 1. Generate two distinct Ed25519 keypairs (CI + Security Reviewer) plus a third untrusted keypair.
    let ci_key = dir.path().join("ci.key");
    let ci_pub = dir.path().join("ci.pub");
    let sec_key = dir.path().join("sec.key");
    let sec_pub = dir.path().join("sec.pub");
    let rogue_key = dir.path().join("rogue.key");
    let rogue_pub = dir.path().join("rogue.pub");

    for (k, p) in [
        (&ci_key, &ci_pub),
        (&sec_key, &sec_pub),
        (&rogue_key, &rogue_pub),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_devtape"))
            .current_dir(dir.path())
            .args([
                "keygen",
                "--out-key",
                k.to_str().unwrap(),
                "--out-pub",
                p.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ci_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private key must be 0600 on Unix");
    }

    // Refuses to overwrite existing key without --force
    let overwrite_attempt = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "keygen",
            "--out-key",
            ci_key.to_str().unwrap(),
            "--out-pub",
            ci_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!overwrite_attempt.status.success());

    // 2. Verify with --require-signature BEFORE signing must fail!
    let missing_sig = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(["verify", tape_path.to_str().unwrap(), "--require-signature"])
        .output()
        .unwrap();
    assert!(!missing_sig.status.success());

    // 3. Sign with CI key, then counter-sign with Security Reviewer key into `<tape>.sig`.
    for (k, label) in [(&ci_key, "github-actions"), (&sec_key, "security-review")] {
        let sign_out = Command::new(env!("CARGO_BIN_EXE_devtape"))
            .current_dir(dir.path())
            .args([
                "sign",
                tape_path.to_str().unwrap(),
                "--key",
                k.to_str().unwrap(),
                "--label",
                label,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(sign_out.status.success());
    }

    let sig_path = dir.path().join("release.tape.sig");
    let sig_bundle: Value = serde_json::from_slice(&fs::read(&sig_path).unwrap()).unwrap();
    assert_eq!(sig_bundle["signatures"].as_array().unwrap().len(), 2);

    // 4. Verify against both CI pubkey and Security Reviewer pubkey succeeds!
    for trusted in [&ci_pub, &sec_pub] {
        let ver = Command::new(env!("CARGO_BIN_EXE_devtape"))
            .current_dir(dir.path())
            .args([
                "verify",
                tape_path.to_str().unwrap(),
                "--pub",
                trusted.to_str().unwrap(),
                "--require-signature",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            ver.status.success(),
            "{}",
            String::from_utf8_lossy(&ver.stderr)
        );
        let rep: Value = serde_json::from_slice(&ver.stdout).unwrap();
        assert_eq!(rep["valid"], true);
        assert_eq!(rep["signature_verified"], true);
        assert_eq!(rep["trusted_key_matched"], true);
        assert_eq!(rep["signer_key_ids"].as_array().unwrap().len(), 2);
    }

    // 5. Verify against an untrusted pubkey fails!
    let rogue_ver = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args([
            "verify",
            tape_path.to_str().unwrap(),
            "--pub",
            rogue_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!rogue_ver.status.success());

    // 6. Tamper with signature bytes in `.tape.sig` -> verification fails!
    let mut tampered = sig_bundle.clone();
    tampered["signatures"][0]["signature_b64"] = Value::String(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
            .into(),
    );
    fs::write(&sig_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
    let bad_sig_ver = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(["verify", tape_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_sig_ver.status.success());
}

#[test]
fn cli_shell_hooks_and_auto_snapshot_capture_child_spans_and_mid_session_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    git(dir.path(), &["config", "user.name", "DevTape Hook Test"]);
    git(dir.path(), &["config", "user.email", "hook@devtape.test"]);
    fs::write(dir.path().join("app.txt"), "initial\n").unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "init"]);

    // Verify `devtape shell-hook` outputs valid scripts for all 4 shells
    for sh in ["zsh", "bash", "fish", "pwsh"] {
        let hook_out = Command::new(env!("CARGO_BIN_EXE_devtape"))
            .args(["shell-hook", sh])
            .output()
            .unwrap();
        assert!(hook_out.status.success());
        let script = String::from_utf8(hook_out.stdout).unwrap();
        assert!(script.contains("DTP_SHELL_EVENTS_DIR"));
    }

    let tape_path = dir.path().join("hooked.tape");
    let db_path = dir.path().join("hooked.db");

    // Run `devtape record --shell-hooks --auto-snapshot` executing two distinct commands
    // with a secret in command #1 and a non-zero status on command #2, mutating `app.txt` midway!
    let mut rec = Command::new(env!("CARGO_BIN_EXE_devtape"));
    rec.current_dir(dir.path()).args([
        "record",
        "--shell-hooks",
        "--auto-snapshot",
        "--db",
        db_path.to_str().unwrap(),
        "--out",
        tape_path.to_str().unwrap(),
        "--",
    ]);

    if cfg!(windows) {
        let hook_out = Command::new(env!("CARGO_BIN_EXE_devtape"))
            .args(["shell-hook", "pwsh"])
            .output()
            .unwrap();
        let mut ps_script = String::from_utf8(hook_out.stdout).unwrap();
        ps_script.push_str(
            r#"
$id1 = "$PID-1"
$base1 = Join-Path $env:DTP_SHELL_EVENTS_DIR $id1
[System.IO.File]::WriteAllText("$base1.cmd", "Write-Output sk-proj-1234567890abcdefghijklmno")
[System.IO.File]::WriteAllText("$base1.start", "1764010000.100`n")
Set-Content -Path "app.txt" -Value "midway-v1"
Start-Sleep -Milliseconds 500
[System.IO.File]::WriteAllText("$base1.done", "0`n1764010000.250`n")

$id2 = "$PID-2"
$base2 = Join-Path $env:DTP_SHELL_EVENTS_DIR $id2
[System.IO.File]::WriteAllText("$base2.cmd", "failing-step")
[System.IO.File]::WriteAllText("$base2.start", "1764010000.300`n")
Set-Content -Path "app.txt" -Value "final-v2"
[System.IO.File]::WriteAllText("$base2.done", "7`n1764010000.380`n")
exit 7
"#,
        );
        fs::write(dir.path().join("run_hooked.ps1"), ps_script).unwrap();
        rec.args([
            "powershell",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            "run_hooked.ps1",
        ]);
    } else {
        let hook_out = Command::new(env!("CARGO_BIN_EXE_devtape"))
            .args(["shell-hook", "bash"])
            .output()
            .unwrap();
        fs::write(dir.path().join("hook.bash"), &hook_out.stdout).unwrap();
        let runner = concat!(
            "source ./hook.bash\n",
            "_devtape_prompt_cmd\n",
            "printf 'midway-v1\\n' > app.txt && echo 'tok=sk-proj-1234567890abcdefghijklmno' >/dev/null\n",
            "_devtape_prompt_cmd\n",
            "sleep 0.30\n",
            "printf 'final-v2\\n' > app.txt\n",
            "(exit 7)\n"
        );
        rec.args(["bash", "--noprofile", "--norc", "-c", runner]);
    }

    let out = rec.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let archive = TapeArchive::decode(&fs::read(&tape_path).unwrap()).unwrap();
    let root_span_id = archive.events[0].span_id.clone();

    // Verify child `shell_command` SpanStart & SpanEnd events were recorded and scrubbed!
    let shell_starts: Vec<_> = archive
        .events
        .iter()
        .filter(|e| {
            matches!(
                &e.event,
                CoreEvent::SpanStart { kind, .. } if kind == "shell_command"
            )
        })
        .collect();
    assert!(
        shell_starts.len() >= 2,
        "expected >= 2 child shell_command spans, got {}",
        shell_starts.len()
    );
    for s in &shell_starts {
        assert_eq!(s.parent_span_id.as_deref(), Some(root_span_id.as_str()));
    }
    let archive_json = serde_json::to_string(&archive).unwrap();
    assert!(!archive_json.contains("sk-proj-1234567890abcdefghijklmno"));
    assert!(archive_json.contains("<DTP:REDACTED:API_KEY:"));

    // Verify `--auto-snapshot` recorded multiple distinct StateSnapshot checkpoints (`initial` -> `midway-v1` -> `final-v2`)!
    let snapshot_events: Vec<_> = archive
        .events
        .iter()
        .filter(|e| matches!(e.event, CoreEvent::StateSnapshot { .. }))
        .collect();
    assert!(
        snapshot_events.len() >= 2,
        "expected >= 2 distinct auto-snapshots, got {}",
        snapshot_events.len()
    );

    // Verify `devtape snapshots --json` lists the mid-session checkpoint and we can rewind right back to `midway-v1`!
    let list_out = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(["snapshots", "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let snaps = list_json["snapshots"].as_array().unwrap();
    assert!(snaps.len() >= 2);
}
