#!/usr/bin/env node
/**
 * Dexmond Pre-Commit Security Gate CLI v1.0.0 (Zero Runtime Dependencies)
 * Gates:
 *   - secret  : Dexmond Shield DLP v2 (shield.dlp_scan / shield.dlp_batch)
 *   - sql-rls : Agent SQL-Alpha v2 (sqlalpha.audit)
 *   - mcp     : Shield MCP 2025-06-18 Auditor (shield.mcp_audit)
 *   - all     : Runs all applicable gates per file
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const DEFAULT_API_BASE = 'https://dexmond.com';
const CLI_VERSION = '1.0.1';
const USER_AGENT = `dexmond-pre-commit/${CLI_VERSION}`;
const VALID_GATES = new Set(['secret', 'sql-rls', 'mcp', 'all']);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const MAX_FILE_BYTES = 262144; // 256 KiB scan ceiling (larger files explicitly reported & fail under --strict)
const DLP_CHUNK_SIZE = 8000;
const DLP_CHUNK_OVERLAP = 256; // overlap catches secrets straddling 8 KB boundaries
const SQL_CHUNK_SIZE = 16000;
const SQL_CHUNK_OVERLAP = 512;

export function sliceOverlappingChunks(text, chunkSize, overlap) {
  if (text.length <= chunkSize) return [{ offset: 0, text }];
  const step = Math.max(1, chunkSize - overlap);
  const chunks = [];
  for (let offset = 0; offset < text.length; offset += step) {
    chunks.push({ offset, text: text.slice(offset, offset + chunkSize) });
    if (offset + chunkSize >= text.length) break;
  }
  return chunks;
}

export function validateApiBase(rawBase) {
  const cleaned = String(rawBase || DEFAULT_API_BASE).trim().replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`Invalid --api-base URL: "${cleaned}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Refusing --api-base URL containing embedded credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Refusing --api-base URL containing query string or fragment.');
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(host))) {
    throw new Error(`Refusing non-HTTPS --api-base "${cleaned}" (only https:// or loopback http:// is allowed).`);
  }
  return cleaned;
}

export function parseArgs(argv) {
  const opts = {
    gate: 'all',
    demo: (process.env.DEXMOND_DEMO_MODE || '').toLowerCase() === 'true',
    apiBase: (process.env.DEXMOND_API_BASE || DEFAULT_API_BASE).replace(/\/+$/, ''),
    apiKey: (process.env.DEXMOND_API_KEY || '').trim(),
    strict: (process.env.DEXMOND_STRICT || '').toLowerCase() === 'true',
    json: false,
    help: false,
    files: [],
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--demo') {
      opts.demo = true;
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--gate') {
      opts.gate = argv[++i] || '';
    } else if (arg.startsWith('--gate=')) {
      opts.gate = arg.slice('--gate='.length);
    } else if (arg === '--api-base') {
      opts.apiBase = (argv[++i] || DEFAULT_API_BASE).replace(/\/+$/, '');
    } else if (arg.startsWith('--api-base=')) {
      opts.apiBase = arg.slice('--api-base='.length).replace(/\/+$/, '');
    } else if (!arg.startsWith('-')) {
      opts.files.push(arg);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  if (!VALID_GATES.has(opts.gate)) {
    throw new Error(`Invalid --gate "${opts.gate}". Expected one of: secret, sql-rls, mcp, all`);
  }
  opts.apiBase = validateApiBase(opts.apiBase);
  return opts;
}

export function offsetToLine(text, offset) {
  const clamped = Math.max(0, Math.min(Number(offset) || 0, text.length));
  let line = 1;
  for (let i = 0; i < clamped; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function extractMcpTools(text) {
  try {
    const parsed = JSON.parse(text);
    const tools = Array.isArray(parsed?.tools)
      ? parsed.tools
      : (Array.isArray(parsed?.result?.tools) ? parsed.result.tools : null);
    if (tools && tools.length > 0 && typeof tools[0]?.name === 'string') {
      return tools;
    }
  } catch (_) {
    // Non-MCP or invalid JSON
  }
  return null;
}

export function scrubSecrets(text, secrets = []) {
  let out = String(text == null ? '' : text);
  for (const s of secrets) {
    if (typeof s === 'string' && s.length >= 6) {
      out = out.split(s).join('[REDACTED]');
    }
  }
  return out.replace(/\b(?:dxk?_(?:live|test)_[A-Za-z0-9_-]{8,})\b/g, '[REDACTED]');
}

export function hasSymlinkComponent(filePath, cwd = process.cwd()) {
  if (!filePath || typeof filePath !== 'string' || /[\0\r\n]/.test(filePath)) return true;
  if (!path.isAbsolute(filePath)) {
    const normalized = path.normalize(filePath);
    const segments = normalized.split(path.sep).filter((s) => s && s !== '.');
    let cursor = cwd;
    for (const seg of segments) {
      if (seg === '..') return true;
      cursor = path.join(cursor, seg);
      try {
        if (fs.lstatSync(cursor).isSymbolicLink()) return true;
      } catch {
        return true;
      }
    }
    return false;
  }
  // For explicit absolute paths (e.g., pre-commit / test temp dirs), verify leaf & ancestors inside cwd
  let st;
  try {
    st = fs.lstatSync(filePath);
  } catch {
    return true;
  }
  if (st.isSymbolicLink()) return true;
  try {
    const realCwd = fs.realpathSync(cwd);
    const rel = path.relative(realCwd, filePath);
    if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
      let cursor = realCwd;
      for (const seg of rel.split(path.sep).filter(Boolean)) {
        cursor = path.join(cursor, seg);
        if (fs.lstatSync(cursor).isSymbolicLink()) return true;
      }
    }
  } catch {
    // Ignore if cwd is inaccessible
  }
  return false;
}

export async function dexCall(service, operation, input, { apiBase, apiKey, demo }, fetchImpl = globalThis.fetch) {
  const safeBase = validateApiBase(apiBase);
  const useDemo = Boolean(demo);
  const url = useDemo ? `${safeBase}/api/demo.php` : `${safeBase}/api/v1/commerce.php`;
  const headers = {
    'Content-Type': 'application/json',
    'User-Agent': USER_AGENT,
  };
  let body;

  if (useDemo) {
    body = { demo: `${service}.${operation}`, input };
  } else {
    if (/[\r\n\0]/.test(String(apiKey || ''))) {
      throw new Error('Control characters rejected in DEXMOND_API_KEY.');
    }
    headers['X-API-Key'] = apiKey;
    headers['Idempotency-Key'] = 'pc-' + crypto.randomBytes(10).toString('hex');
    body = { service, operation, input };
  }

  const res = await fetchImpl(url, {
    method: 'POST',
    redirect: 'error',
    headers,
    body: JSON.stringify(body),
    signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(15000) : undefined,
  });

  let data;
  try {
    data = await res.json();
  } catch (_) {
    throw new Error(`Non-JSON response from ${url} (HTTP ${res.status})`);
  }
  if (!res.ok || !data.ok) {
    throw new Error(scrubSecrets(data.error || `Dexmond API error (HTTP ${res.status})`, [apiKey]));
  }
  return data;
}

export async function runGate(opts, fetchImpl = globalThis.fetch) {
  if (!opts.demo && !opts.apiKey) {
    const err = new Error('DEXMOND_API_KEY is required (or pass --demo / set DEXMOND_DEMO_MODE=true for public preview).');
    err.exitCode = 2;
    throw err;
  }

  const findings = [];
  const skippedFiles = [];
  let filesScanned = 0;

  for (const filePath of opts.files) {
    // Never follow leaf or parent-directory symlinks (prevents exfiltration of files outside the repo)
    if (hasSymlinkComponent(filePath)) {
      skippedFiles.push({ file: filePath, reason: 'symlink_or_unreadable' });
      continue;
    }
    let st;
    try {
      st = fs.lstatSync(filePath);
    } catch {
      skippedFiles.push({ file: filePath, reason: 'unreadable' });
      continue;
    }
    if (st.isSymbolicLink() || !st.isFile() || st.size === 0) continue;
    if (st.size > MAX_FILE_BYTES) {
      skippedFiles.push({ file: filePath, reason: 'exceeds_max_file_bytes', size: st.size, max_bytes: MAX_FILE_BYTES });
      continue;
    }

    const text = fs.readFileSync(filePath, 'utf8');
    if (text.includes('\u0000')) {
      skippedFiles.push({ file: filePath, reason: 'binary_file' });
      continue;
    }
    const ext = path.extname(filePath).toLowerCase();
    let scannedThisFile = false;

    if (opts.gate === 'secret' || opts.gate === 'all') {
      scannedThisFile = true;
      const seenDlp = new Set();
      for (const chunk of sliceOverlappingChunks(text, DLP_CHUNK_SIZE, DLP_CHUNK_OVERLAP)) {
        const res = await dexCall('shield', 'dlp_scan', { text: chunk.text, include_pii: false }, opts, fetchImpl);
        for (const item of res.data?.findings || []) {
          const absStart = typeof item.start === 'number' ? chunk.offset + item.start : chunk.offset;
          const line = offsetToLine(text, absStart);
          const ruleId = `DEXMOND_DLP_${String(item.type || 'SECRET').toUpperCase()}`;
          const dedupeKey = `${line}:${ruleId}:${item.masked_preview || ''}`;
          if (seenDlp.has(dedupeKey)) continue;
          seenDlp.add(dedupeKey);
          findings.push({
            gate: 'dexmond-secret-gate',
            file: filePath,
            line,
            ruleId,
            severity: String(item.severity || 'high').toLowerCase(),
            message: `Leaked secret (${item.type || 'credential'}${item.masked_preview ? `: ${item.masked_preview}` : ''}). Rotate immediately and remove before committing.`,
          });
        }
      }
    }

    if ((opts.gate === 'sql-rls' || opts.gate === 'all') && ext === '.sql') {
      scannedThisFile = true;
      const seenSql = new Set();
      for (const chunk of sliceOverlappingChunks(text, SQL_CHUNK_SIZE, SQL_CHUNK_OVERLAP)) {
        const res = await dexCall('sqlalpha', 'audit', { sql: chunk.text }, opts, fetchImpl);
        for (const sf of res.data?.findings || []) {
          const ruleId = `DEXMOND_SQL_${String(sf.code || 'VIOLATION').toUpperCase()}`;
          const msg = `${sf.message || sf.code} — ${sf.fix || sf.remediation || 'Enable and FORCE PostgreSQL RLS.'}`;
          const dedupeKey = `${ruleId}:${msg}`;
          if (seenSql.has(dedupeKey)) continue;
          seenSql.add(dedupeKey);
          findings.push({
            gate: 'dexmond-sql-rls-gate',
            file: filePath,
            line: offsetToLine(text, chunk.offset),
            ruleId,
            severity: String(sf.severity || 'high').toLowerCase(),
            message: msg,
          });
        }
      }
    }

    if ((opts.gate === 'mcp' || opts.gate === 'all') && ext === '.json') {
      const tools = extractMcpTools(text);
      if (tools) {
        scannedThisFile = true;
        const res = await dexCall('shield', 'mcp_audit', { tools }, opts, fetchImpl);
        for (const mf of res.data?.findings || []) {
          findings.push({
            gate: 'dexmond-mcp-audit',
            file: filePath,
            line: 1,
            ruleId: String(mf.rule_id || 'MCP-AUDIT-FINDING'),
            severity: String(mf.severity || 'high').toLowerCase(),
            message: `[${mf.tool || 'mcp'}] ${mf.message || mf.rule_id}`,
          });
        }
      }
    }

    if (scannedThisFile) filesScanned++;
  }

  const oversizedSkips = skippedFiles.filter((s) => s.reason === 'exceeds_max_file_bytes');
  if (opts.strict && oversizedSkips.length > 0) {
    for (const s of oversizedSkips) {
      findings.push({
        gate: 'dexmond-strict-size-gate',
        file: s.file,
        line: 1,
        ruleId: 'DEXMOND_FILE_EXCEEDS_MAX_SCAN_BYTES',
        severity: 'high',
        message: `File size (${s.size} bytes) exceeds ${s.max_bytes}-byte scan ceiling under --strict mode (refusing silent skip).`,
      });
    }
  }

  return {
    ok: findings.length === 0,
    gate: opts.gate,
    mode: opts.demo ? 'demo_mode' : 'live_api',
    strict: Boolean(opts.strict),
    files_scanned: filesScanned,
    skipped_files: skippedFiles,
    total_findings: findings.length,
    findings,
  };
}

function printHelp() {
  console.log(`Dexmond Pre-Commit Security Gate v${CLI_VERSION}

Usage:
  dexmond-pre-commit [--gate secret|sql-rls|mcp|all] [--demo] [--strict] [--json] <files...>

Environment:
  DEXMOND_API_KEY    Your dx_live_... key from https://dexmond.com/dashboard.html#developer
  DEXMOND_DEMO_MODE  Set "true" to use public /api/demo.php preview
  DEXMOND_STRICT     Set "true" to fail closed when files exceed the 256 KiB scan ceiling
  DEXMOND_API_BASE   Override API base URL (default: https://dexmond.com)
`);
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (opts.files.length === 0) {
    if (opts.json) console.log(JSON.stringify({ ok: true, gate: opts.gate, files_scanned: 0, total_findings: 0, findings: [] }));
    process.exit(0);
  }

  try {
    const result = await runGate(opts);
    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.ok) {
      console.log(`PASS [dexmond-pre-commit:${result.gate}] ${result.files_scanned} file(s) clean (${result.mode})`);
      if (result.skipped_files && result.skipped_files.length > 0) {
        console.warn(`WARN [dexmond-pre-commit] ${result.skipped_files.length} file(s) skipped (use --strict to fail on oversized files):`);
        for (const s of result.skipped_files) {
          console.warn(`  - ${s.file}: ${s.reason}`);
        }
      }
    } else {
      console.error(`FAIL [dexmond-pre-commit:${result.gate}] ${result.total_findings} finding(s) in ${result.files_scanned} file(s) (${result.mode}):`);
      for (const f of result.findings) {
        console.error(`  - [${f.severity.toUpperCase()}] ${f.file}:${f.line} ${f.ruleId}: ${f.message}`);
      }
    }
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    console.error(`Dexmond Pre-Commit error: ${scrubSecrets(err.message, [opts?.apiKey, process.env.DEXMOND_API_KEY])}`);
    process.exit(err.exitCode || 2);
  }
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main();
}
