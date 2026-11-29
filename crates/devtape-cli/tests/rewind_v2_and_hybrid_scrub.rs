#![forbid(unsafe_code)]

use dtp_codec::TapeArchive;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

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

fn devtape_json(dir: &Path, args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "devtape {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn cli_snapshots_diff_ago_and_selective_path_rewind_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    git(dir.path(), &["init", "-q"]);
    git(dir.path(), &["config", "user.name", "DevTape CLI Test"]);
    git(dir.path(), &["config", "user.email", "cli@devtape.test"]);

    fs::write(dir.path().join("README.md"), "# baseline\n").unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    fs::write(
        dir.path().join("src/keep.rs"),
        "pub fn keep() -> i32 { 1 }\n",
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "init"]);

    let snap1 = devtape_json(dir.path(), &["snapshot", "--label", "step-1"]);
    let id1 = snap1["snapshot_id"].as_str().unwrap().to_string();
    assert!(snap1["created_at_ms"].as_u64().unwrap() > 0);

    thread::sleep(Duration::from_millis(120));
    fs::write(dir.path().join("README.md"), "# step-2\n").unwrap();
    let snap2 = devtape_json(dir.path(), &["snapshot", "--label", "step-2"]);
    let id2 = snap2["snapshot_id"].as_str().unwrap().to_string();

    // Mutate working tree across multiple files
    fs::write(dir.path().join("src/lib.rs"), "pub fn broken() {}\n").unwrap();
    fs::write(
        dir.path().join("src/keep.rs"),
        "pub fn keep_edited() -> i32 { 2 }\n",
    )
    .unwrap();
    fs::write(dir.path().join("src/temp_bad.rs"), "// unwanted\n").unwrap();

    // 1. `devtape snapshots --json`
    let list = devtape_json(dir.path(), &["snapshots", "--json"]);
    assert_eq!(list["snapshots"].as_array().unwrap().len(), 2);
    assert_eq!(list["latest_snapshot_id"].as_str().unwrap(), id2);

    // 2. `devtape snapshot-diff <id1> --json`
    let diff = devtape_json(dir.path(), &["snapshot-diff", &id1, "--json"]);
    let added: Vec<&str> = diff["added_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let modified: Vec<&str> = diff["modified_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(added.contains(&"src/temp_bad.rs"));
    assert!(modified.contains(&"src/lib.rs"));
    assert!(modified.contains(&"src/keep.rs"));
    assert!(diff["patch"].as_str().unwrap().contains("-pub fn ok()"));

    // 3. `devtape rewind --to <id1> --path src/lib.rs --path src/temp_bad.rs`
    let selective = devtape_json(
        dir.path(),
        &[
            "rewind",
            "--to",
            &id1,
            "--path",
            "src/lib.rs",
            "--path",
            "src/temp_bad.rs",
        ],
    );
    assert_eq!(selective["restored_paths"].as_array().unwrap().len(), 2);
    assert_eq!(
        fs::read_to_string(dir.path().join("src/lib.rs")).unwrap(),
        "pub fn ok() -> i32 { 1 }\n"
    );
    assert!(!dir.path().join("src/temp_bad.rs").exists());
    // Unselected modified files must remain untouched!
    assert_eq!(
        fs::read_to_string(dir.path().join("src/keep.rs")).unwrap(),
        "pub fn keep_edited() -> i32 { 2 }\n"
    );

    // 4. `devtape undo-rewind` restores exact pre-rewind working tree
    devtape_json(dir.path(), &["undo-rewind"]);
    assert_eq!(
        fs::read_to_string(dir.path().join("src/lib.rs")).unwrap(),
        "pub fn broken() {}\n"
    );
    assert!(dir.path().join("src/temp_bad.rs").exists());

    // 5. `devtape rewind --ago 50ms` rewinds to step-2 (or earlier)
    thread::sleep(Duration::from_millis(80));
    let ago_res = devtape_json(dir.path(), &["rewind", "--ago", "50ms"]);
    assert_eq!(ago_res["target"]["snapshot_id"].as_str().unwrap(), id2);
    assert_eq!(
        fs::read_to_string(dir.path().join("README.md")).unwrap(),
        "# step-2\n"
    );
}

#[test]
fn cli_hybrid_scrub_db_urls_env_secrets_and_toml_entropy_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let toml = r#"
[entropy]
enabled = true
min_len = 24
threshold = 4.1
"#;
    fs::write(dir.path().join(".devtape.toml"), toml).unwrap();

    // 1. Verify `devtape scrub-check` redacts DB URLs, .env secrets, and high-entropy tokens
    // while preserving normal identifiers and hex digests.
    let mut child = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .arg("scrub-check")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = concat!(
        "conn=postgres://svc_user:Pr0dP@ssw0rd99@db.internal:5432/core\n",
        "WEBHOOK_SECRET=\"whsec_plain_secret_value_12345\"\n",
        "entropy_tok=X7mQ2kP9vR4wL8nT1zB6cF3hJ5gN0sD8\n",
        "safe_sha=45317bb3ee8760561bd254b0eaa1e579915dc064a5e52030d97270e99af5edf8\n"
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(stdout.contains("<DTP:REDACTED:DB_URL:"));
    assert!(!stdout.contains("Pr0dP@ssw0rd99"));
    assert!(stdout.contains("WEBHOOK_SECRET=\"<DTP:REDACTED:ENV_SECRET:"));
    assert!(!stdout.contains("whsec_plain_secret_value_12345"));
    assert!(stdout.contains("<DTP:REDACTED:HIGH_ENTROPY:"));
    assert!(!stdout.contains("X7mQ2kP9vR4wL8nT1zB6cF3hJ5gN0sD8"));
    assert!(
        stdout.contains("45317bb3ee8760561bd254b0eaa1e579915dc064a5e52030d97270e99af5edf8"),
        "hex sha256 must not be redacted by entropy scanner"
    );
    assert!(stderr.contains("ruleset=dtp-scrub-0.1+custom:"));

    // 2. Verify `devtape record` propagates `.devtape.toml` `[entropy]` into PTY recording & attestation.
    let tape = dir.path().join("entropy.tape");
    let db = dir.path().join("entropy.db");
    let mut rec_args = vec![
        "record".to_string(),
        "--db".to_string(),
        db.to_str().unwrap().to_string(),
        "--out".to_string(),
        tape.to_str().unwrap().to_string(),
        "--".to_string(),
    ];
    if cfg!(windows) {
        rec_args.extend(
            ["cmd.exe", "/C", "echo tok=Z9pL3mK8xQ2vR7wN4tY1bC6fH5jG0sD4"].map(String::from),
        );
    } else {
        rec_args.extend(
            [
                "sh",
                "-c",
                "printf 'tok=Z9pL3mK8xQ2vR7wN4tY1bC6fH5jG0sD4\\n'",
            ]
            .map(String::from),
        );
    }
    let rec = Command::new(env!("CARGO_BIN_EXE_devtape"))
        .current_dir(dir.path())
        .args(&rec_args)
        .output()
        .unwrap();
    assert!(rec.status.success());

    let archive = TapeArchive::decode(&fs::read(&tape).unwrap()).unwrap();
    assert!(archive
        .manifest
        .redaction
        .ruleset_version
        .starts_with("dtp-scrub-0.1+custom:"));
    let json = serde_json::to_string(&archive).unwrap();
    assert!(!json.contains("Z9pL3mK8xQ2vR7wN4tY1bC6fH5jG0sD4"));
    assert!(json.contains("<DTP:REDACTED:HIGH_ENTROPY:"));
}
