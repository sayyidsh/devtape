import json
from pathlib import Path

import pytest
from devtape_dtp import decode_tape_json, sanitize_ansi

VECTORS = Path(__file__).resolve().parents[3] / "spec" / "conformance"
MANIFEST = json.loads((VECTORS / "manifest.json").read_text())


def test_manifest_coverage():
    assert len(MANIFEST) == 19
    assert sum(v["expected"] == "valid" for v in MANIFEST) == 13


@pytest.mark.parametrize("vector", MANIFEST, ids=lambda v: v["filename"])
def test_conformance(vector):
    data = (VECTORS / vector["filename"]).read_bytes()
    if vector["expected"] == "valid":
        decoded = json.loads(decode_tape_json(data))
        assert decoded["manifest"]["session_id"]
        if vector["filename"] == "17_mcp_tool_exchange_custom_scrub.tape":
            assert decoded["manifest"]["extensions"] == ["ext.mcp.v1"]
            assert decoded["manifest"]["redaction"]["ruleset_version"].startswith(
                "dtp-scrub-0.1+custom:"
            )
            assert any(
                ev["event"].get("extension_id") == "ext.mcp.v1"
                for ev in decoded["events"]
            )
        if vector["filename"] == "18_otlp_import_and_hybrid_scrub.tape":
            assert decoded["manifest"]["extensions"] == ["ext.http.v1", "ext.otel.v1"]
            assert decoded["manifest"]["redaction"]["redacted_count"] == 3
            assert any(
                ev["event"].get("extension_id") == "ext.otel.v1"
                for ev in decoded["events"]
            )
        if vector["filename"] == "19_hooked_shell_spans_and_otel_dag.tape":
            assert decoded["manifest"]["extensions"] == ["ext.git.v1", "ext.otel.v1"]
            assert any(
                ev["event"].get("kind") == "shell_command"
                and ev.get("parent_span_id") == "sp_root_01"
                for ev in decoded["events"]
            )
            assert any(
                ev.get("span_id") == "sp_otel_child_01"
                and ev.get("parent_span_id") == "sp_sh_cmd_01"
                for ev in decoded["events"]
            )
    else:
        with pytest.raises(ValueError):
            decode_tape_json(data)


def test_osc52_removed():
    assert sanitize_ansi("hello\x1b]52;c;secret\x07world") == "helloworld"
