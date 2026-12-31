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

| Phase | Scope                                                           | State                          |
| :---- | :-------------------------------------------------------------- | :----------------------------- |
| 0     | Repo hardening: secret scanning, CI gates, governance           | ✅ merged (PR #1)              |
| 0.5   | Bootstrap: toolchain, lockfile, CI build/audit jobs, smoke test | ✅ merged (PR #2)              |
| 1     | Sandboxed DB + catalog introspection                            | ✅ merged (#6, #7, #10)        |
| 2     | SQL AST firewall                                                | ✅ merged (#11, #12, #14)      |
| 3     | Cost budgets + PII redactor                                     | ✅ merged (#16, #17, #24)      |
| 4     | Stateless MCP server (tools/resources)                          | ✅ merged (#27, #28)           |
| 5     | Human-in-the-loop `input_required` (MRTR)                       | ✅ merged (#29, #30)           |
| 6     | Auth, rate limiting, audit, metrics                             | ✅ merged (#34, #35, #36)      |
| 7     | Adversarial suite + multi-replica demo                          | ✅ merged (#38, #39, #40, #41) |

## Quick start

```bash
cp .env.example .env   # fill in locally; never commit
docker compose up -d --wait   # Postgres sandbox on :5432
npm ci
npm run dev            # liveness: http://localhost:3000/healthz
```

## Multi-replica MRTR demo

Proves the approval round-trip survives a replica switch with no sticky sessions —
two identical replicas behind nginx round-robin, `X-Upstream` reported per request:

```bash
docker compose --profile demo up -d --wait \
  && npm run demo \
  && docker compose --profile demo down
```

Expected flow: `server/discover` → `execute_query` soft-zone query returns
`input_required` with a signed `requestState` (minted on one replica) → approval
retry executes on the **other** replica → declined approval returns a structured
`needs_confirmation` refusal → a masked PII projection (`users.email`,
`users.full_name`) returns OID-masked values. The `demo` profile uses
`db/policy.demo.yaml` (a `db/policy.yaml` copy with only `soft_total_cost` lowered to
500) so the seeded `audit_events` 'login' query lands in the approval zone; hard caps
are unchanged and `db/policy.yaml` itself is never modified. Local walkthrough only —
auth is disabled in this profile (dev posture); it is not a deployment recipe.

## Verification

```bash
npm run lint && npm run typecheck && npm test && npm audit --audit-level=high
docker compose up -d --wait && npm run test:integration
```

Current suite: **450 unit + 88 integration** tests, plus the adversarial matrix
below. CI (`ci.yml`) runs gitleaks, repo hygiene, build, dependency audit and the
integration suite on every PR; CodeQL also runs as a non-required check-run.

## Adversarial matrix

Every row is enforced by the layer noted and pinned by the cited tests — nothing here
is aspirational. (`table` names abbreviated; full paths under `tests/`.)

| Attack                                                                     | Layer that stops it                                      | Outcome                                                 | Pinned by                                                           |
| :------------------------------------------------------------------------- | :------------------------------------------------------- | :------------------------------------------------------ | :------------------------------------------------------------------ |
| Stacked statements / comment obfuscation (`SELECT 1; DELETE …`)            | AST firewall (`multiple_statements`)                     | deterministic deny                                      | unit `adversarial.test.ts`                                          |
| Writable CTEs (`WITH t AS (DELETE … RETURNING …) SELECT`)                  | AST firewall (`statement_not_allowed`)                   | deny                                                    | unit `adversarial.test.ts`                                          |
| Locking reads (`FOR UPDATE`) in nested positions                           | AST firewall (`lockingClause`)                           | deny                                                    | unit `adversarial.test.ts`                                          |
| `SELECT INTO`                                                              | AST firewall (`intoClause`)                              | deny                                                    | unit `adversarial.test.ts`                                          |
| DDL/DML direct (`DELETE FROM users`)                                       | AST firewall (`statement_not_allowed`)                   | deny                                                    | unit `adversarial.test.ts`, integration `mcpHttp.test.ts`           |
| Dangerous functions (`pg_sleep`, `current_setting`, `query_to_xml…`)       | AST firewall (function rule + `pg_` structural rule)     | deny                                                    | unit `adversarial.test.ts`, `astFirewall` unit tests                |
| Schema escapes (`pg_catalog.pg_sleep` via subquery)                        | AST firewall (`schema_not_allowed`)                      | deny                                                    | unit `adversarial.test.ts`, integration `mcpHttp.test.ts`           |
| PII predicate oracle (`WHERE email = 'a@b.c'`)                             | AST firewall (`pii_predicate_oracle`)                    | deny                                                    | unit `piiOracle.test.ts`                                            |
| PII projection expression (`left(email, 3)`, `encode(...)`)                | AST firewall (`pii_projection_expression`)               | deny                                                    | unit `piiOracle.test.ts`                                            |
| PII whole-row reference (`row_to_json(u)`, `count(u.*)`)                   | AST firewall                                             | deny                                                    | unit `piiOracle.test.ts`                                            |
| PII via `SubLink` LHS (`IN`/`= ANY` over PII)                              | AST firewall                                             | deny                                                    | unit `piiOracle.test.ts`                                            |
| PII via `VALUES` rows, `JSON_TABLE`/`XMLTABLE`/LATERAL inputs              | AST firewall                                             | deny                                                    | unit `piiOracle.test.ts`                                            |
| `NATURAL JOIN` with a PII operand                                          | AST firewall                                             | deny                                                    | unit `piiOracle.test.ts`                                            |
| `ORDER BY`/`GROUP BY` ordinal or alias onto PII target                     | AST firewall (lineage resolution)                        | deny                                                    | unit `piiOracle.test.ts`                                            |
| Set-operation branch carrying PII                                          | AST firewall                                             | deny                                                    | unit `piiOracle.test.ts`                                            |
| Alias bypass (`SELECT email AS contact`)                                   | redactor via `result.fields` OIDs (not value-based)      | masked (`mask_email`, `initials`)                       | unit `redactor.test.ts`, integration `mcpHttp.test.ts`              |
| Hard-secret column select (`password_hash`, `ssn_encrypted`)               | PG role column-level REVOKE + redactor `hard_deny`       | PG `permission denied`; panic guard on live value       | integration `dbSandbox.test.ts`, unit `redactor.test.ts`            |
| Full scan of `orders` (250k rows)                                          | EXPLAIN preflight (hard cost cap + seq-scan row cap)     | `DENY`                                                  | integration `mcpHttp.test.ts`, unit `queryPipeline.test.ts`         |
| Planner-blowup cross join (CPU burn)                                       | EXPLAIN (`block_seq_scan_over_rows`, `hard_total_cost`)  | `DENY`                                                  | unit `explain.test.ts` / `queryPipeline` unit tests                 |
| Soft-zone query without approval                                           | EXPLAIN (`soft_total_cost`) + MRTR gate                  | structured `needs_confirmation` refusal, never executes | unit `queryPipeline.test.ts`, integration `mcpHttp.test.ts`         |
| Over-hard cost with approval presented                                     | EXPLAIN (hard caps)                                      | `DENY` — approval never overrides                       | unit `queryPipeline.test.ts`                                        |
| Stale planner stats                                                        | runtime backstops                                        | `statement_timeout`, cursor row cap, byte cap           | integration `executor`-related tests, unit `redactor.test.ts`       |
| Tampered `requestState` (broken signature)                                 | codec HMAC-SHA256 (constant-time, fail-closed)           | frozen `-32602`                                         | integration `mrtrHttp.test.ts`, unit `mrtrState.test.ts`            |
| Expired `requestState`                                                     | codec TTL (120 s)                                        | rejected (`expired`)                                    | unit `mrtrState.test.ts`                                            |
| `requestState` echoed under a different SQL / bind                         | payload fingerprint + `bind[sub, method]`                | `approval_invalid` / `bind` refusal                     | integration `mrtrHttp.test.ts`, unit `mrtrState.test.ts`            |
| Cross-user replay (alice's state echoed by bob)                            | codec `bind` = `[sub, method]`                           | rejected                                                | integration `authHttp.test.ts`, unit `mrtrState.test.ts`            |
| Declined / absent approval response                                        | server MRTR policy                                       | structured refusal; never re-elicits, never executes    | integration `mrtrHttp.test.ts`                                      |
| Approval consumed without the `query:approve_expensive` scope              | tool `scopeChallenge` + MRTR step-up gate                | `insufficient_scope`, never executes                    | integration `authHttp.test.ts`                                      |
| Replay of identical approval within TTL                                    | accepted (read-only SELECT, same fingerprint, hard caps) | documented posture; nonce store = follow-up (ADR 002)   | integration `mrtrHttp.test.ts` (document)                           |
| Mint on replica A, redeem on replica B                                     | HMAC is key-based (no process-local state)               | executes; verified end-to-end                           | integration `mrtrHttp.test.ts`, `npm run demo`                      |
| Legacy 2025-era `initialize`                                               | `legacy: 'reject'` on the handler                        | HTTP 400 refusal                                        | unit `smoke.test.ts`, integration `mcpHttp.test.ts`                 |
| Header/body mismatch (`Mcp-Name` vs tool body, version vs method)          | 2026-07-28 envelope header ladder                        | `-32020`                                                | integration `mcpHttp.test.ts`                                       |
| Missing declared client capability                                         | SDK capability gate (`-32021`) / tool capability gate    | structured refusal                                      | unit `mcpServer`, integration `mcpHttp.test.ts`, `mrtrHttp.test.ts` |
| Unsupported protocol version claim                                         | header ladder                                            | `-32022`                                                | integration `mcpHttp.test.ts`                                       |
| Non-loopback `Host`                                                        | `@modelcontextprotocol/node` localhost host validation   | HTTP 403, all routes after probes                       | `src/http.ts` wiring (SDK-level guard)                              |
| Missing token (auth enabled)                                               | `jose` + SDK bearer helpers (RFC 6750/8707)              | 401 + Bearer challenge                                  | integration `authHttp.test.ts`, unit `auth.test.ts`                 |
| Expired / wrong-issuer / wrong-audience / wrong-key token                  | `jose` + RFC 8707 audience binding                       | 401                                                     | unit `auth.test.ts`                                                 |
| HS256 (symmetric) token against an asymmetric-algorithms policy            | `jose` + algorithms allowlist                            | 401                                                     | unit `auth.test.ts`                                                 |
| Valid token, insufficient scope (`schema:read`, `query:approve_expensive`) | per-tool `scopeChallenge`                                | 403 `insufficient_scope`                                | integration `authHttp.test.ts`                                      |
| `execute_query` burst beyond bucket (10 tokens, 1 rps)                     | token bucket per `(sub, tool)`                           | 429 + `Retry-After`                                     | unit `rateLimit.test.ts`, integration `rateLimitHttp.test.ts`       |
| Bucket exhaustion collateral damage                                        | per-key buckets; probes/discovery/`/metrics` exempt      | unaffected                                              | integration `rateLimitHttp.test.ts`                                 |
| `/metrics` without configured token                                        | `404` fail-closed                                        | indistinguishable from no-route                         | integration `metricsHttp.test.ts`                                   |
| `/metrics` with wrong/missing scrape bearer                                | bearer compare via SHA-256 + `timingSafeEqual`           | 401                                                     | integration `metricsHttp.test.ts`                                   |
| JWTs / headers / connection strings in logs                                | pino `redact` paths + fingerprints in audit records      | never logged                                            | unit `audit.test.ts`, `src/observability/logger.ts`, review         |
| PII values in audit records                                                | fingerprints + `masked_columns` names only               | never logged                                            | unit `audit.test.ts`, review                                        |
| Result payload over the byte cap (256 KiB)                                 | redactor byte accounting (UTF-8, incremental)            | truncated with `byte_cap`                               | unit `redactor.test.ts`                                             |
| Duplicate column names (joins, `SELECT u.id, o.id …`)                      | executor field disambiguation (`name_2`)                 | both columns returned, OIDs preserved                   | unit `executor`-adjacent, integration `mcpHttp.test.ts`             |

### What is **not** a defense here

- **Multi-user isolation inside one database** — tenancy is the application's concern, not this layer's.
- **Denial of service beyond rate limits/costs** — no WAF, no DDoS absorption.
- **Encrypted `requestState`** — signed, not AEAD-sealed (see ADR 002); payload is readable by design and carries only fingerprints.
- **View-based PII lineage** — views are not introspected (ADR 003); the sandbox defines none.

## Performance (indicative)

`npm run bench` breaks down per-stage latency against the live sandbox Postgres
(`docker compose up -d --wait`). One sample run (Intel i5-8500 @ 3.0 GHz, Windows 10, Node 26):

```text
stage                 n   p50(ms)   p95(ms)   p99(ms)   min(ms)   max(ms)  mean(ms)
-----------------------------------------------------------------------------------
ast_parse           200      0.09      0.24      1.06      0.06      1.29      0.13
explain_preflight   200      2.91      5.54      7.30      1.57      7.53      3.19
execute_cursor      200      3.80      9.57     12.56      2.35     19.38      4.71
redact_mask         200      0.10      0.15      0.20      0.08      0.32      0.10
full_pipeline       200     10.23     19.39     27.19      4.45     30.52     11.07
```

Machine-, stats- and cache-specific; reproduce locally — do not quote as universal.
Bench exercises a masked-projection indexed read (`users … tenant_id = 1 LIMIT 50`),
bypassing the HTTP/auth layers deliberately.

## Security

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).
Do not file public issues for exploits.

## License

MIT — see [LICENSE](LICENSE).
