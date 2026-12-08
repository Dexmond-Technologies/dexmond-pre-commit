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
const VALID_GATES = new Set(['secret', 'sql-rls', 'mcp', 'all']);

export function parseArgs(argv) {
  const opts = {
    gate: 'all',
    demo: (process.env.DEXMOND_DEMO_MODE || '').toLowerCase() === 'true',
    apiBase: (process.env.DEXMOND_API_BASE || DEFAULT_API_BASE).replace(/\/+$/, ''),
    apiKey: (process.env.DEXMOND_API_KEY || '').trim(),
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

export async function dexCall(service, operation, input, { apiBase, apiKey, demo }, fetchImpl = globalThis.fetch) {
  const useDemo = Boolean(demo);
  const url = useDemo ? `${apiBase}/api/demo.php` : `${apiBase}/api/v1/commerce.php`;
  const headers = { 'Content-Type': 'application/json' };
  let body;

  if (useDemo) {
    body = { demo: `${service}.${operation}`, input };
  } else {
    headers['X-API-Key'] = apiKey;
    headers['Idempotency-Key'] = 'pc-' + crypto.randomBytes(10).toString('hex');
    body = { service, operation, input };
  }

  const res = await fetchImpl(url, {
    method: 'POST',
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
    throw new Error(data.error || `Dexmond API error (HTTP ${res.status})`);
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
  let filesScanned = 0;

  for (const filePath of opts.files) {
    if (!fs.existsSync(filePath)) continue;
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size === 0 || st.size > 65536) continue;

    const text = fs.readFileSync(filePath, 'utf8');
    if (text.includes('\u0000')) continue; // skip binary files
    const ext = path.extname(filePath).toLowerCase();
    let scannedThisFile = false;

    if (opts.gate === 'secret' || opts.gate === 'all') {
      scannedThisFile = true;
      const res = await dexCall('shield', 'dlp_scan', { text: text.slice(0, 8000), include_pii: false }, opts, fetchImpl);
      for (const item of res.data?.findings || []) {
        findings.push({
          gate: 'dexmond-secret-gate',
          file: filePath,
          line: typeof item.start === 'number' ? offsetToLine(text, item.start) : 1,
          ruleId: `DEXMOND_DLP_${String(item.type || 'SECRET').toUpperCase()}`,
          severity: String(item.severity || 'high').toLowerCase(),
          message: `Leaked secret (${item.type || 'credential'}${item.masked_preview ? `: ${item.masked_preview}` : ''}). Rotate immediately and remove before committing.`,
        });
      }
    }

    if ((opts.gate === 'sql-rls' || opts.gate === 'all') && ext === '.sql') {
      scannedThisFile = true;
      const res = await dexCall('sqlalpha', 'audit', { sql: text.slice(0, 16000) }, opts, fetchImpl);
      for (const sf of res.data?.findings || []) {
        findings.push({
          gate: 'dexmond-sql-rls-gate',
          file: filePath,
          line: 1,
          ruleId: `DEXMOND_SQL_${String(sf.code || 'VIOLATION').toUpperCase()}`,
          severity: String(sf.severity || 'high').toLowerCase(),
          message: `${sf.message || sf.code} — ${sf.fix || sf.remediation || 'Enable and FORCE PostgreSQL RLS.'}`,
        });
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

  return {
    ok: findings.length === 0,
    gate: opts.gate,
    mode: opts.demo ? 'demo_mode' : 'live_api',
    files_scanned: filesScanned,
    total_findings: findings.length,
    findings,
  };
}

function printHelp() {
  console.log(`Dexmond Pre-Commit Security Gate v1.0.0

Usage:
  dexmond-pre-commit [--gate secret|sql-rls|mcp|all] [--demo] [--json] <files...>

Environment:
  DEXMOND_API_KEY    Your dx_live_... key from https://dexmond.com/dashboard.html#developer
  DEXMOND_DEMO_MODE  Set "true" to use public /api/demo.php preview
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
    } else {
      console.error(`FAIL [dexmond-pre-commit:${result.gate}] ${result.total_findings} finding(s) in ${result.files_scanned} file(s) (${result.mode}):`);
      for (const f of result.findings) {
        console.error(`  - [${f.severity.toUpperCase()}] ${f.file}:${f.line} ${f.ruleId}: ${f.message}`);
      }
    }
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    console.error(`Dexmond Pre-Commit error: ${err.message}`);
    process.exit(err.exitCode || 2);
  }
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main();
}
