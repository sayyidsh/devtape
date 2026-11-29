use dtp_codec::*;
use std::{fs, io::Cursor, path::PathBuf};

fn manifest() -> TapeManifest {
    TapeManifest {
        spec_version: "0.1.0".into(),
        session_id: "vector".into(),
        os: "test".into(),
        arch: "test".into(),
        shell: "sh".into(),
        qos_mode: QosMode::ZeroStall,
        export_profile: ExportProfile::Full,
        extensions: vec![],
        redaction: RedactionAttestation {
            ruleset_version: "dtp-scrub-0.1".into(),
            redacted_count: 0,
            local_map_excluded: true,
        },
    }
}
fn envelope(seq: u64, event: CoreEvent) -> EventEnvelope {
    EventEnvelope {
        seq,
        hlc: HlcTimestamp {
            physical_ms: 1000,
            logical: seq as u32,
            node_id: 1,
        },
        span_id: "root".into(),
        parent_span_id: None,
        event,
    }
}
fn container(archive: &TapeArchive) -> Vec<u8> {
    let json = serde_json::to_vec(archive).unwrap();
    let mut out = b"DTAP01\0\x01".to_vec();
    out.extend_from_slice(&(json.len() as u64).to_be_bytes());
    out.extend(zstd::stream::encode_all(Cursor::new(json), 3).unwrap());
    out
}
fn start() -> CoreEvent {
    CoreEvent::SessionStart {
        sanitized_cwd: "~".into(),
        env_fingerprint: "test".into(),
    }
}
fn end() -> CoreEvent {
    CoreEvent::SessionEnd {
        total_events: 2,
        duration_ms: 1,
    }
}
#[test]
fn generate_and_validate_conformance_vectors() {
    let mut vectors: Vec<(String, String, String, Vec<u8>)> = Vec::new();
    let names = [
        "minimal_session",
        "command_span_stdout",
        "multichannel_stdio",
        "split_chunk_redacted_secrets",
        "qos0_drop_marker",
        "state_snapshot_safe_paths",
        "hlc_causal_dag_nested_spans",
        "unknown_future_extension_v99",
        "export_profile_diff_only",
        "export_profile_trace_only",
    ];
    for (i, name) in names.iter().enumerate() {
        let mut m = manifest();
        let mut events = vec![envelope(1, start())];
        let mut add = |e| events.push(envelope(events.len() as u64 + 1, e));
        match i {
            1 => {
                add(CoreEvent::SpanStart {
                    kind: "command".into(),
                    label: "echo hi".into(),
                });
                add(CoreEvent::StreamChunk {
                    channel: StreamChannel::Stdout,
                    data: "hi".into(),
                });
                add(CoreEvent::SpanEnd {
                    exit_code: 0,
                    duration_ms: 1,
                });
            }
            2 => {
                for channel in [
                    StreamChannel::Stdin,
                    StreamChannel::Stdout,
                    StreamChannel::Stderr,
                ] {
                    add(CoreEvent::StreamChunk {
                        channel,
                        data: "data".into(),
                    });
                }
            }
            3 => {
                m.redaction.redacted_count = 2;
                add(CoreEvent::StreamChunk {
                    channel: StreamChannel::Stdout,
                    data: "<DTP:REDACTED:API_KEY:123456> <DTP:REDACTED:AWS_KEY:abcdef>".into(),
                });
            }
            4 => add(CoreEvent::DropMarker {
                bytes_dropped: 123,
                reason: "backpressure".into(),
            }),
            5 => add(CoreEvent::StateSnapshot {
                tree_blake3: "abc".into(),
                changed_files: vec!["src/lib.rs".into(), "Cargo.toml".into()],
            }),
            6 => {
                add(CoreEvent::SpanStart {
                    kind: "child".into(),
                    label: "nested".into(),
                });
                events[1].span_id = "child".into();
                events[1].parent_span_id = Some("root".into());
                events[1].hlc.node_id = 2;
            }
            7 => add(CoreEvent::Extension {
                extension_id: "ext.future.v99".into(),
                event_name: "future".into(),
                payload: serde_json::json!({"hello": [1,2,3]}),
            }),
            8 => m.export_profile = ExportProfile::DiffOnly,
            9 => m.export_profile = ExportProfile::TraceOnly,
            _ => {}
        }
        events.push(envelope(events.len() as u64 + 1, end()));
        let archive = TapeArchive::new(m, events).unwrap();
        vectors.push((
            format!("{:02}_{}.tape", i + 1, name),
            "valid".into(),
            name.to_string(),
            archive.encode().unwrap(),
        ));
    }
    let base = vectors[0].3.clone();
    let mut invalid = base.clone();
    invalid[0] = b'X';
    vectors.push((
        "11_invalid_magic_header.tape".into(),
        "InvalidMagic".into(),
        "invalid magic".into(),
        invalid,
    ));
    let mut invalid = base.clone();
    invalid[6..8].copy_from_slice(&99u16.to_be_bytes());
    vectors.push((
        "12_unsupported_version_99.tape".into(),
        "UnsupportedVersion(99)".into(),
        "unsupported version".into(),
        invalid,
    ));
    let mut invalid = base.clone();
    invalid[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
    vectors.push((
        "13_decompression_bomb_declared_header.tape".into(),
        "DecompressionLimitExceeded".into(),
        "declared size exceeds limit".into(),
        invalid,
    ));
    let zeros = vec![0u8; 1024 * 1024];
    let mut bomb = b"DTAP01\0\x01".to_vec();
    bomb.extend_from_slice(&4096u64.to_be_bytes());
    bomb.extend(zstd::stream::encode_all(Cursor::new(zeros), 3).unwrap());
    vectors.push((
        "14_decompression_bomb_zstd_stream.tape".into(),
        "DecompressionLimitExceeded".into(),
        "compressed zeros exceed ratio".into(),
        bomb,
    ));
    let mut archive = TapeArchive::decode(&base).unwrap();
    archive.events.push(envelope(
        3,
        CoreEvent::StateSnapshot {
            tree_blake3: "x".into(),
            changed_files: vec!["../../etc/passwd".into()],
        },
    ));
    vectors.push((
        "15_path_traversal_dotdot.tape".into(),
        "UnsafePath".into(),
        "path traversal".into(),
        container(&archive),
    ));
    let mut archive = TapeArchive::decode(&base).unwrap();
    archive.integrity_blake3 = "bad".into();
    vectors.push((
        "16_tampered_integrity_blake3.tape".into(),
        "IntegrityMismatch".into(),
        "integrity tampering".into(),
        container(&archive),
    ));
    let mut mcp_manifest = manifest();
    mcp_manifest.extensions = vec!["ext.mcp.v1".into()];
    mcp_manifest.redaction = RedactionAttestation {
        ruleset_version: "dtp-scrub-0.1+custom:9a8b7c".into(),
        redacted_count: 1,
        local_map_excluded: true,
    };
    let mcp_events = vec![
        envelope(1, start()),
        envelope(
            2,
            CoreEvent::Extension {
                extension_id: "ext.mcp.v1".into(),
                event_name: "mcp_exchange".into(),
                payload: serde_json::json!({
                    "server": "repo-inspector",
                    "id": 1,
                    "method": "tools/call",
                    "tool_name": "search_logs",
                    "status": "ok",
                    "is_error": false,
                    "latency_ms": 8,
                    "params": {
                        "name": "search_logs",
                        "arguments": { "token": "<DTP:REDACTED:CORP_TOKEN:1a2b3c>" }
                    },
                    "response": {
                        "content": [{ "type": "text", "text": "matched 1 event" }],
                        "isError": false
                    },
                    "truncated": false
                }),
            },
        ),
        envelope(
            3,
            CoreEvent::SessionEnd {
                total_events: 3,
                duration_ms: 9,
            },
        ),
    ];
    let mcp_archive = TapeArchive::new(mcp_manifest, mcp_events).unwrap();
    vectors.push((
        "17_mcp_tool_exchange_custom_scrub.tape".into(),
        "valid".into(),
        "mcp_tool_exchange_custom_scrub".into(),
        mcp_archive.encode().unwrap(),
    ));
    let mut otlp_manifest = manifest();
    otlp_manifest.extensions = vec!["ext.http.v1".into(), "ext.otel.v1".into()];
    otlp_manifest.redaction = RedactionAttestation {
        ruleset_version: "dtp-scrub-0.1+custom:c4e8f1".into(),
        redacted_count: 3,
        local_map_excluded: true,
    };
    let mut otlp_span_start = envelope(
        2,
        CoreEvent::SpanStart {
            kind: "http_tx".into(),
            label: "POST /v1/checkout".into(),
        },
    );
    otlp_span_start.span_id = "00f067aa0ba902b7".into();
    otlp_span_start.parent_span_id = Some("root".into());
    let mut otlp_attrs = envelope(
        3,
        CoreEvent::Extension {
            extension_id: "ext.otel.v1".into(),
            event_name: "span_attributes".into(),
            payload: serde_json::json!({
                "name": "POST /v1/checkout",
                "attributes": {
                    "db.connection_string": "<DTP:REDACTED:DB_URL:7f3a91>",
                    "env.secret": "WEBHOOK_SECRET=<DTP:REDACTED:ENV_SECRET:8b2d4e>",
                    "session.token": "<DTP:REDACTED:HIGH_ENTROPY:3c9e1a>"
                }
            }),
        },
    );
    otlp_attrs.span_id = "00f067aa0ba902b7".into();
    otlp_attrs.parent_span_id = Some("root".into());
    let mut otlp_http = envelope(
        4,
        CoreEvent::Extension {
            extension_id: "ext.http.v1".into(),
            event_name: "http_exchange".into(),
            payload: serde_json::json!({
                "method": "POST",
                "url": "https://api.internal/v1/checkout",
                "request_headers": [],
                "response_headers": [],
                "request_body": "",
                "response_body": "",
                "request_body_truncated": false,
                "response_body_truncated": false,
                "status": 503,
                "latency_ms": 42,
                "request_bytes": 0,
                "response_bytes": 0,
                "bytes": 0
            }),
        },
    );
    otlp_http.span_id = "00f067aa0ba902b7".into();
    otlp_http.parent_span_id = Some("root".into());
    let mut otlp_span_end = envelope(
        5,
        CoreEvent::SpanEnd {
            exit_code: 1,
            duration_ms: 42,
        },
    );
    otlp_span_end.span_id = "00f067aa0ba902b7".into();
    otlp_span_end.parent_span_id = Some("root".into());
    let otlp_events = vec![
        envelope(1, start()),
        otlp_span_start,
        otlp_attrs,
        otlp_http,
        otlp_span_end,
        envelope(
            6,
            CoreEvent::SessionEnd {
                total_events: 6,
                duration_ms: 43,
            },
        ),
    ];
    let otlp_archive = TapeArchive::new(otlp_manifest, otlp_events).unwrap();
    vectors.push((
        "18_otlp_import_and_hybrid_scrub.tape".into(),
        "valid".into(),
        "otlp_import_and_hybrid_scrub".into(),
        otlp_archive.encode().unwrap(),
    ));

    let mut dag_manifest = manifest();
    dag_manifest.session_id = "vector-19-spans-dag".into();
    dag_manifest.extensions = vec!["ext.git.v1".into(), "ext.otel.v1".into()];
    dag_manifest.redaction.ruleset_version = "dtp-scrub-0.1+custom:9e4b2c".into();
    dag_manifest.redaction.redacted_count = 1;
    let span_env =
        |seq: u64, span_id: &str, parent: Option<&str>, event: CoreEvent| EventEnvelope {
            seq,
            hlc: HlcTimestamp {
                physical_ms: 2_000 + seq,
                logical: 0,
                node_id: 1,
            },
            span_id: span_id.into(),
            parent_span_id: parent.map(str::to_owned),
            event,
        };
    let dag_events = vec![
        span_env(
            1,
            "sp_root_01",
            None,
            CoreEvent::SessionStart {
                sanitized_cwd: "~/projects/api".into(),
                env_fingerprint: "dtp-v0.7".into(),
            },
        ),
        span_env(
            2,
            "sp_root_01",
            None,
            CoreEvent::SpanStart {
                kind: "command".into(),
                label: "zsh".into(),
            },
        ),
        span_env(
            3,
            "sp_sh_cmd_01",
            Some("sp_root_01"),
            CoreEvent::SpanStart {
                kind: "shell_command".into(),
                label: "cargo test -- <DTP:REDACTED:API_KEY:a4c891>".into(),
            },
        ),
        span_env(
            4,
            "sp_otel_child_01",
            Some("sp_sh_cmd_01"),
            CoreEvent::SpanStart {
                kind: "otel_span".into(),
                label: "db.migrate".into(),
            },
        ),
        span_env(
            5,
            "sp_otel_child_01",
            Some("sp_sh_cmd_01"),
            CoreEvent::Extension {
                extension_id: "ext.otel.v1".into(),
                event_name: "span_attributes".into(),
                payload: serde_json::json!({
                    "name": "db.migrate",
                    "attributes": {
                        "db.system": "postgresql",
                        "service.name": "api-worker"
                    }
                }),
            },
        ),
        span_env(
            6,
            "sp_otel_child_01",
            Some("sp_sh_cmd_01"),
            CoreEvent::SpanEnd {
                exit_code: 1,
                duration_ms: 19,
            },
        ),
        span_env(
            7,
            "sp_sh_cmd_01",
            Some("sp_root_01"),
            CoreEvent::SpanEnd {
                exit_code: 101,
                duration_ms: 48,
            },
        ),
        span_env(
            8,
            "sp_root_01",
            None,
            CoreEvent::StateSnapshot {
                tree_blake3: "4f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0"
                    .into(),
                changed_files: vec!["migrations/001_init.sql".into()],
            },
        ),
        span_env(
            9,
            "sp_root_01",
            None,
            CoreEvent::Extension {
                extension_id: "ext.git.v1".into(),
                event_name: "shadow_snapshot".into(),
                payload: serde_json::json!({
                    "snapshot_id": "auto_snap_01",
                    "git_tree_oid": "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                    "head_oid": "a912bb975fe986d7928d5236fd4ec30b8f410921",
                    "branch": "main"
                }),
            },
        ),
        span_env(
            10,
            "sp_root_01",
            None,
            CoreEvent::SpanEnd {
                exit_code: 101,
                duration_ms: 52,
            },
        ),
        span_env(
            11,
            "sp_root_01",
            None,
            CoreEvent::SessionEnd {
                total_events: 11,
                duration_ms: 55,
            },
        ),
    ];
    let dag_archive = TapeArchive::new(dag_manifest, dag_events).unwrap();
    vectors.push((
        "19_hooked_shell_spans_and_otel_dag.tape".into(),
        "valid".into(),
        "hooked_shell_spans_and_otel_dag".into(),
        dag_archive.encode().unwrap(),
    ));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance");
    fs::create_dir_all(&dir).unwrap();
    let mut index = Vec::new();
    for (name, expected, description, bytes) in vectors {
        let result = TapeArchive::decode(&bytes);
        let ok = matches!(
            (&*expected, result),
            ("valid", Ok(_))
                | ("InvalidMagic", Err(CodecError::InvalidMagic))
                | (
                    "UnsupportedVersion(99)",
                    Err(CodecError::UnsupportedVersion(99))
                )
                | (
                    "DecompressionLimitExceeded",
                    Err(CodecError::DecompressionLimitExceeded { .. })
                )
                | ("UnsafePath", Err(CodecError::UnsafePath(_)))
                | ("IntegrityMismatch", Err(CodecError::IntegrityMismatch))
        );
        assert!(ok, "{name} expected {expected}");
        let path = dir.join(&name);
        if path.exists() {
            assert_eq!(
                fs::read(&path).unwrap(),
                bytes,
                "golden vector changed: {name}"
            );
        } else {
            fs::write(path, bytes).unwrap();
        }
        index.push(
            serde_json::json!({"filename":name,"expected":expected,"description":description}),
        );
    }
    let manifest_path = dir.join("manifest.json");
    let expected = serde_json::to_vec_pretty(&index).unwrap();
    if manifest_path.exists() {
        assert_eq!(fs::read(manifest_path).unwrap(), expected);
    } else {
        fs::write(manifest_path, expected).unwrap();
    }
}
