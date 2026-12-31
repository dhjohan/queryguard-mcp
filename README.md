# queryguard-mcp

A **stateless Model Context Protocol (MCP) server** that fronts read-only
PostgreSQL access with a defense-in-depth pipeline for AI agents:

1. **Protocol & auth layer** — strict `2026-07-28` header validation, JWT with
   RFC 8707 audience binding, per-principal rate limiting
2. **SQL AST firewall** — the real Postgres parser (`@libpg-query/parser`, WASM):
   single read-only statement, denied functions, PII-oracle defense, row caps
3. **Cost-budget preflight** — `EXPLAIN (FORMAT JSON)` verdicts: allow,
   human-confirm (`input_required`), or deny
4. **Output redactor** — catalog-backed PII masking via `result.fields` OIDs,
   byte/row truncation
5. **Audit & metrics** — structured JSON audit log (fingerprints + verdicts only), zero-dependency Prometheus metrics on token-gated GET /metrics

Plus a least-privilege Postgres sandbox (read-only role, statement timeouts,
column-level revokes) as the final backstop.

## Status

| Phase | Scope                                                           | State                     |
| :---- | :-------------------------------------------------------------- | :------------------------ |
| 0     | Repo hardening: secret scanning, CI gates, governance           | ✅ merged (PR #1)         |
| 0.5   | Bootstrap: toolchain, lockfile, CI build/audit jobs, smoke test | ✅ merged (PR #2)         |
| 1     | Sandboxed DB + catalog introspection                            | ✅ merged (#6, #7, #10)   |
| 2     | SQL AST firewall                                                | ✅ merged (#11, #12, #14) |
| 3     | Cost budgets + PII redactor                                     | ✅ merged (#16, #17, #24) |
| 4     | Stateless MCP server (tools/resources)                          | ✅ merged (#27, #28)      |
| 5     | Human-in-the-loop `input_required` (MRTR)                       | ✅ merged (#29, #30)      |
| 6     | Auth, rate limiting, audit, metrics                             | ✅ merged (#34, #35, #36) |
| 7     | Adversarial suite + multi-replica demo                          | ⏳ planned                |

## Quick start

```bash
cp .env.example .env   # fill in locally; never commit
docker compose up -d --wait   # Postgres sandbox on :5432
npm ci
npm run dev            # liveness: http://localhost:3000/healthz
```

## Verification

```bash
npm run lint && npm run typecheck && npm test && npm audit --audit-level=high
docker compose up -d --wait && npm run test:integration
```

## Security

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).
Do not file public issues for exploits.

## License

MIT — see [LICENSE](LICENSE).
