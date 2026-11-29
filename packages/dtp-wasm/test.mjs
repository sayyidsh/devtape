import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { initDtpWasm, decodeTape, decode_and_sanitize_tape_json } from './index.mjs';
const dir = new URL('../../spec/conformance/', import.meta.url);
const manifest = JSON.parse(await readFile(new URL('manifest.json', dir), 'utf8'));
await initDtpWasm();
assert.equal(manifest.length, 19);
let valid = 0, invalid = 0;
for (const vector of manifest) {
  const bytes = await readFile(new URL(vector.filename, dir));
  if (vector.expected === 'valid') {
    const decoded = decodeTape(bytes);
    assert.ok(decoded.manifest.session_id, vector.filename);
    if (vector.filename === '17_mcp_tool_exchange_custom_scrub.tape') {
      assert.deepEqual(decoded.manifest.extensions, ['ext.mcp.v1']);
      assert.ok(decoded.manifest.redaction.ruleset_version.startsWith('dtp-scrub-0.1+custom:'));
      assert.ok(decoded.events.some(e => e.event.extension_id === 'ext.mcp.v1'));
    }
    if (vector.filename === '18_otlp_import_and_hybrid_scrub.tape') {
      assert.deepEqual(decoded.manifest.extensions, ['ext.http.v1', 'ext.otel.v1']);
      assert.equal(decoded.manifest.redaction.redacted_count, 3);
      assert.ok(decoded.events.some(e => e.event.extension_id === 'ext.otel.v1'));
      assert.ok(decoded.events.some(e => e.event.extension_id === 'ext.http.v1'));
    }
    if (vector.filename === '19_hooked_shell_spans_and_otel_dag.tape') {
      assert.deepEqual(decoded.manifest.extensions, ['ext.git.v1', 'ext.otel.v1']);
      assert.ok(decoded.events.some(e => e.event.kind === 'shell_command' && e.parent_span_id === 'sp_root_01'));
      assert.ok(decoded.events.some(e => e.span_id === 'sp_otel_child_01' && e.parent_span_id === 'sp_sh_cmd_01'));
    }
    valid++;
  } else {
    assert.throws(() => decode_and_sanitize_tape_json(bytes), undefined, vector.filename);
    invalid++;
  }
}
assert.equal(valid, 13); assert.equal(invalid, 6);
const wrapped = await readFile(new URL('01_minimal_session.tape', dir));
wrapped.writeBigUInt64BE(1n << 32n, 8);
assert.throws(() => decode_and_sanitize_tape_json(wrapped));
console.log(`WASM conformance: ${valid} valid, ${invalid} invalid, 1 64-bit header wrap-around passed`);
