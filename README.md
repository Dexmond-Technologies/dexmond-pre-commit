# Dexmond Pre-Commit Security Gates

[![CI](https://github.com/Dexmond-Technologies/dexmond-pre-commit/actions/workflows/ci.yml/badge.svg)](https://github.com/Dexmond-Technologies/dexmond-pre-commit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency [`pre-commit`](https://pre-commit.com/) hooks powered by **Dexmond Technologies** EU-hosted security engines. Stop leaked credentials, broken Supabase/PostgreSQL RLS policies, and poisoned MCP tool manifests **before they ever enter Git history**.

## Hooks Provided

| Hook ID | Engine | What It Catches |
|---|---|---|
| `dexmond-secret-gate` | **Shield DLP v2** (`shield.dlp_scan`) | AWS/GCP/GitHub/Stripe/OpenAI keys, private keys, JWTs, high-entropy secrets |
| `dexmond-sql-rls-gate` | **Agent SQL-Alpha v2** (`sqlalpha.audit`) | Missing `ENABLE`/`FORCE ROW LEVEL SECURITY`, permissive `USING (true)` policies, SQLi |
| `dexmond-mcp-audit` | **Shield MCP Auditor** (`shield.mcp_audit`) | Hidden prompt injections in MCP tool descriptions, `~/.ssh`/`.env` exfiltration hints, secret args in `inputSchema`, missing MCP `2025-06-18` annotations |

## Quickstart (`.pre-commit-config.yaml`)

### Option A: Zero-Signup Preview (`--demo`)
```yaml
repos:
  - repo: https://github.com/Dexmond-Technologies/dexmond-pre-commit
    rev: v1.0.0
    hooks:
      - id: dexmond-secret-gate
        args: [--demo]
      - id: dexmond-sql-rls-gate
        args: [--demo]
      - id: dexmond-mcp-audit
        args: [--demo]
```

### Option B: Full API Mode (`DEXMOND_API_KEY`)
Mint a free `dx_live_...` key at [dexmond.com/register.php](https://dexmond.com/register.php) (**5,000 free welcome credits / €5.00 value** included):

```bash
export DEXMOND_API_KEY="dx_live_YOUR_KEY"
```

```yaml
repos:
  - repo: https://github.com/Dexmond-Technologies/dexmond-pre-commit
    rev: v1.0.0
    hooks:
      - id: dexmond-secret-gate
      - id: dexmond-sql-rls-gate
      - id: dexmond-mcp-audit
```

Install hooks locally:
```bash
pre-commit install
pre-commit run --all-files
```

## Standalone CLI Usage

```bash
node bin/dexmond-pre-commit.mjs --gate secret --demo src/config.js
node bin/dexmond-pre-commit.mjs --gate sql-rls --demo migrations/001_init.sql
node bin/dexmond-pre-commit.mjs --gate mcp --demo mcp-tools.json
```

## Testing

```bash
npm test
# With live https://dexmond.com/api/demo.php verification:
DEXMOND_LIVE_TEST=1 npm test
```

## License

MIT © Dexmond Technologies Ltd (Ireland, CRO 821095)
