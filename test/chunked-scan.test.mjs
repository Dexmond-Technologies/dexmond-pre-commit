import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseArgs, runGate, sliceOverlappingChunks } from '../bin/dexmond-pre-commit.mjs';

test('sliceOverlappingChunks catches secrets straddling 8000-byte boundary and past 8000 bytes', () => {
  const secret = 'sk-proj-BOUNDARY_SECRET_1234567890ABCDEF';
  const padded = 'a'.repeat(7990) + secret + '\n' + 'b'.repeat(5000);
  const chunks = sliceOverlappingChunks(padded, 8000, 256);
  assert.ok(chunks.length >= 2);
  assert.ok(chunks.some((c) => c.text.includes(secret)), 'overlapping window must contain full straddling secret');
});

test('runGate detects secret placed at byte 12000 (past legacy 8KB truncation) with accurate line number', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dex-pc-chunk-'));
  try {
    const file = path.join(dir, 'large.env');
    const prefix = Array.from({ length: 400 }, (_, i) => `SAFE_LINE_${i}=ok_value_padding_123456`).join('\n') + '\n';
    assert.ok(prefix.length > 10000, 'prefix must exceed legacy 8KB slice');
    const secretLine = 'OPENAI_API_KEY=sk-proj-EVASION_TEST_SECRET_99999999\n';
    fs.writeFileSync(file, prefix + secretLine, 'utf8');

    const mockFetch = async (_url, init) => {
      const body = JSON.parse(init.body);
      const text = body.input.text || '';
      const idx = text.indexOf('sk-proj-EVASION_TEST_SECRET_99999999');
      const findings = idx >= 0
        ? [{ type: 'openai_api_key', severity: 'critical', start: idx, masked_preview: 'sk-proj-EVAS...9999' }]
        : [];
      return { ok: true, status: 200, json: async () => ({ ok: true, data: { findings } }) };
    };

    const opts = parseArgs(['--gate', 'secret', '--demo', file]);
    const res = await runGate(opts, mockFetch);
    assert.equal(res.ok, false, 'secret past 8KB MUST fail the gate');
    assert.equal(res.total_findings, 1, 'overlapping chunks must deduplicate identical finding');
    assert.equal(res.findings[0].line, 401, 'line number must reflect absolute offset in full file');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('runGate reports oversized (>256KB) files in skipped_files and fails closed under --strict', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dex-pc-big-'));
  try {
    const huge = path.join(dir, 'huge.txt');
    fs.writeFileSync(huge, 'x'.repeat(270000), 'utf8');
    const mockFetch = async () => ({ ok: true, status: 200, json: async () => ({ ok: true, data: { findings: [] } }) });

    const nonStrict = await runGate(parseArgs(['--gate', 'secret', '--demo', huge]), mockFetch);
    assert.equal(nonStrict.ok, true);
    assert.equal(nonStrict.skipped_files.length, 1);
    assert.equal(nonStrict.skipped_files[0].reason, 'exceeds_max_file_bytes');

    const strictRes = await runGate(parseArgs(['--gate', 'secret', '--demo', '--strict', huge]), mockFetch);
    assert.equal(strictRes.ok, false, '--strict must fail closed on oversized files');
    assert.equal(strictRes.findings[0].ruleId, 'DEXMOND_FILE_EXCEEDS_MAX_SCAN_BYTES');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
