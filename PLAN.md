# PLAN.md

Canonical implementation roadmap for `queryguard-mcp`. Supersedes the original blueprint;
amendments agreed on 2026-12-25 are folded in (marked ✎). One step = one branch = one PR;
each step stops at a review gate before the next begins. Rules: `AGENTS.md` ·
design: `ARCHITECTURE.md` · state: `HANDOFF.md`.

## Status board

| Step     | Scope                                                            | State                              |
| :------- | :--------------------------------------------------------------- | :--------------------------------- |
| Phase −1 | Repo hardening: secret scanning, CI gates, governance, ruleset   | ✅ merged (PR #1)                  |
| Step 1   | Bootstrap: toolchain, lockfile, CI build/audit gates, smoke test | ✅ merged (PR #2)                  |
| Phase 1  | Sandboxed DB + catalog introspection                             | ✅ merged (#6, #7, #10)            |
| Phase 2  | SQL AST firewall                                                 | ✅ merged (#11, #12, #14)          |
| Phase 3  | Cost budgets + PII redactor                                      | ✅ 3a (#16) · 3b (#17) · 3c (#24)  |
| Phase 4  | Stateless MCP server (tools/resources)                           | ✅ merged (#27, #28)               |
| Phase 5  | Human-in-the-loop `input_required` (MRTR)                        | ✅ merged (#29, #30)               |
| Phase 6  | Auth, rate limiting, audit, metrics                              | ✅ merged (6a #34, 6b #35, 6c #36) |
| Phase 7  | Adversarial suite + multi-replica demo + README polish           | ✅ merged (#38, #39, #40, #41)     |

> **Post-review remediation (2026-12-29).** A third-party security review of the Phase 1–3
> code landed six hardening PRs: #20 (PII-oracle / firewall bypasses), #21 (denied functions),
> #22 (EXPLAIN preflight rollback + filter extraction), #23 (redactor byte cap + prototype
> safety), #24 (Phase 3c fixtures), #25 (catalog index validity, probe-path normalization,
> verdict-matrix catch-all). Per-PR decisions are logged in `HANDOFF.md` §2.

## Phase 1 — Sandboxed DB + catalog (three PRs)

**Status:** 1a ✅ merged (PR #6) · 1b ✅ merged (PR #7) · 1c ✅ merged (PR #10).

1. **DB sandbox.** `db/init/01_roles.sql` (`queryguard_ro`: `default_transaction_read_only=on`,
   `statement_timeout=3000ms`, `lock_timeout=500ms`, `idle_in_transaction_session_timeout=5000ms`;
   schema USAGE + table SELECT grants; column-level `REVOKE SELECT` on `users.password_hash`,
   `api_keys.secret_hash`, `users.ssn_encrypted`). `02_schema.sql`: tenants/users/orders/
   order_items/payments/audit_events/api_keys with three sensitivity tiers. `03_seed.sql`:
   ~250k orders, ~50k audit_events, ~10k users via `generate_series`, one deliberately missing
   index (e.g. `audit_events(event_type)`) so EXPLAIN produces real Seq Scans.
   **Exit:** integration test as `queryguard_ro` proves `INSERT/UPDATE/DROP/pg_sleep` and
   `SELECT password_hash` all fail natively at Postgres; `/readyz` returns 200 once the
   pool pings.
2. **Catalog introspection.** `src/db/catalog.ts`: startup + TTL-refreshed map of
   `(oid, attnum) → {schema, table, column, dataType, piiRule}` and
   `table → {reltuples, sizeBytes, indexes, columns}` from `information_schema` + `pg_catalog`.
3. **Policy schema.** `src/policy/schema.ts` (Zod) + `db/policy.yaml`: allowed schemas,
   denied tables, limits (`default_row_limit`, `max_row_limit`, `max_result_bytes`,
   `statement_timeout_ms`), budgets (soft/hard total cost & rows, `block_seq_scan_over_rows`),
   denied functions, PII rules with `strategy` + `allow_filter`. ✎ Include an explicit
   verdict decision matrix (soft/hard × seq-scan → `ALLOW/NEEDS_CONFIRMATION/DENY`) as data,
   not prose.

## Phase 2 — SQL AST firewall (three PRs)

**Status:** 2a ✅ merged (PR #11) · 2b ✅ merged (PR #12) · 2c ✅ merged (PR #14).

1. **Core validation** (`src/policy/astFirewall.ts`): single-statement rule; top-level
   `SelectStmt` only (or `ExplainStmt` wrapping one for `explain_query`; never `EXPLAIN ANALYZE`);
   reject `intoClause`, `lockingClause`, and any DML node (`Insert/Update/Delete/Merge/Copy`)
   anywhere including writable CTEs and subqueries; recursive walk rejecting denied schemas/
   tables and denied/`pg_`-prefixed functions (schema-qualified, lowercased).
2. **PII oracle + limits** ✎: reject `allow_filter: false` column references inside
   `whereClause/havingClause/groupClause/sortClause/join predicates` and inside projection
   `FuncCall/A_Expr` (closes the `tableID = 0` expression channel); track CTE column lineage;
   LIMIT enforcement via ✎ `pg` cursor row cap (`max_row_limit + 1`, truncate, kill cursor) —
   never SQL wrapping or deparser rewriting.
3. **Adversarial unit suite** (40+ cases) ✅ (PR #14): stacked statements, comment-obfuscated attacks,
   writable CTEs, `SELECT INTO`, `FOR UPDATE`, subquery smuggling, PII oracles
   (`WHERE email LIKE 'a%'`, `ORDER BY phone`), whole-row JSON smuggling (`to_jsonb(u)`),
   plus legitimate complex analytics that must pass (joins, windows, read-only CTEs, aggs).

**Exit:** all 40+ cases deterministic; legitimate analytics pass.

## Phase 3 — Cost budgets + redactor

**Status:** 3a ✅ merged (PR #16) · 3b ✅ merged (PR #17) · 3c ✅ merged (PR #24). Hardened by
review remediation: EXPLAIN preflight #22, redactor #23.

1. `src/guard/explain.ts` ✅ (PR #16): recursive `Plan` traversal (`rootTotalCost`, rows, Seq Scans over
   threshold, warnings, index hints from catalog); verdict per the Phase 1 matrix; runs inside
   `BEGIN READ ONLY` + `SET LOCAL statement_timeout`.
2. `src/guard/redactor.ts` ✅ (PR #17): `result.fields` OID lookup → mask strategies
   (`mask_email`, `initials`, `redact_full`, `hard_deny` panic guard); incremental
   byte/row truncation with `{truncated, truncation_reason}`.
3. Fixtures + unit tests ✅ (PR #24): aliased emails, nested Seq Scans, cost spikes, oversized JSON.

## Phase 4 — Stateless MCP server

**Status:** ✅ complete — 4a cursor executor + query pipeline (PR #27); 4b MCP surface + wiring
(PR #28).

1. `src/mcp/serverFactory.ts` ✅ (PR #28) + `createMcpHandler(factory, { legacy: 'reject' })` wired in
   `src/http.ts` (done in Step 1; extended here). `server/discover` with
   `supportedVersions`, capabilities, instructions, `ttlMs`, `cacheScope`.
2. Cacheable resources ✅ (PR #28): `schema://catalog`, `schema://tables/{name}`, `policy://summary`.
3. Tools (keep to three) ✅ (PR #28): `inspect_table`, `explain_query`, `execute_query` (full pipeline
   via `src/guard/queryPipeline.ts`, PR #27; `resultType: "complete"` payload with
   columns/rows/rowCount/truncated/maskedColumns/explainSummary/executionMs).
4. HTTP integration tests ✅ (PR #28): header spoofing (`-32020`), missing client capability
   (`-32021`), unsupported version (`-32022`), cache headers.

## Phase 5 — MRTR `input_required`

**Status:** ✅ complete — 5a request-state codec + pipeline approval plumbing (PR #29); 5b
`execute_query` elicitation flow + two-replica integration test (PR #30). Deviations from the
✎ amendment (principal binding → Phase 6; exact-argument SHA-256 instead of canonicalized
SQL; replay-within-TTL accepted, ADR-002 nonce store remains the follow-up) are recorded in
`HANDOFF.md` §2.

1. ✎ Mint/verify via SDK `createRequestStateCodec` (HMAC-SHA256, TTL ~2 min, `bind` =
   JWT `sub` + SHA-256(canonicalized SQL + limit)); payload carries only non-sensitive fields.
   ✅ (5a) — codec TTL 120s, `bind` = request method in Phase 5 (no JWT exists yet); payload
   `{ v, sql_sha256, limit, minted_at }`; principal binding lands with Phase 6 auth.
2. Capability gate: emit `inputRequests` only when the client declares `elicitation.form`;
   otherwise structured error suggesting `explain_query`/narrowing. ✅ (5b) — gate is
   deliberately stricter than the SDK seam's `-32021` coverage check (a form-less client gets
   the structured refusal, not a protocol error).
3. Retry path: verify signature/expiry/`sub`/`sql_sha256`; re-run AST firewall + hard caps
   before execution; log approval reason. ✅ (5b) — signature/expiry via the seam hook;
   `sql_sha256` + enforced limit via the pipeline's `approval_invalid` check; `sub` deferred
   to Phase 6. The full pipeline (including AST firewall + hard caps) re-runs on every round.
4. Two-replica integration test (separate processes sharing only the HMAC secret); tamper,
   expiry, cross-user replay, and swapped-SQL cases all reject. ✅ (5b) — cross-process mint/
   retry + tampered-state tests; expiry and bind-mismatch pinned at codec level (unit);
   cross-user replay needs the Phase 6 principal binding.

## Phase 6 — Auth, rate limiting, audit, metrics

**Status:** ✅ complete — 6a JWT/JWKS auth + per-tool scopes + principal-bound MRTR (PR #34);
6b token-bucket rate limiter (PR #35); 6c audit record + Prometheus metrics + token-gated
`/metrics` (PR #36).

1. `src/auth/jwt.ts` ✅ (6a) — JWKS verify via the SDK bearer helpers, `iss` + `aud`
   (RFC 8707 resource indicator), scope challenges per tool (`schema:read`, `query:explain`,
   `query:execute`, `query:approve_expensive`). The RFC 9728 protected-resource metadata
   endpoint is served unauthenticated at `/.well-known/oauth-protected-resource*`; AS metadata
   pass-through is deliberately NOT served (it would fabricate AS endpoints). Step-up scope
   `query:approve_expensive` gates MRTR approval presentation/consumption with a structured
   refusal (never executes, never re-elicits); auth-disabled deployments tolerate absent
   authInfo. The MRTR codec `bind` was upgraded to `JSON.stringify([sub, method])` (cross-user
   replay rejected at the codec; two-distinct-`sub` case pinned by integration test).
   `ctx.http.authInfo` is not in the published SDK types, hence the narrow-cast readers in
   `src/auth/context.ts`.
2. `src/auth/rateLimit.ts` ✅ (6b) — token bucket per `(principal, toolKey)`; `429` +
   `Retry-After`; bounded LRU (`maxBuckets` 10 000); defaults 30 tokens / 5 rps,
   `execute_query` 10/1, `explain_query` 20/2; principals are the verified `sub` (or `anon`).
   Process-local by design — a per-replica bound, matching the stateless fleet; document the
   Redis-for-fleet caveat when moving beyond a single replica pair (see Phase 7).
3. `src/observability/` ✅ (6c) — pino audit record, one per tool/resource call, fingerprints
   and verdicts only (15 fields, dedicated `queryguard-audit` instance, `x-request-id` bound via
   `AsyncLocalStorage`); zero-dependency Prometheus registry (text format 0.0.4) scraped from
   token-gated `GET /metrics` (404 unless `METRICS_TOKEN` is set); `/healthz` stays live;
   `/readyz` landed in Phase 1 with the db pool.

## Phase 7 — Adversarial matrix, demo, polish

**Status:** 7a ✅ (#38) · 7b ✅ (#39) · 7c ✅ (#40) · 7d ✅ (#41, this PR).

1. docker-compose: Postgres + two replicas + nginx round-robin; script proves
   discover → `input_required` (replica A) → retry `complete` (replica B), no sticky sessions.
   ✅ shipped as the `demo` compose profile + `npm run demo` (`scripts/demo-mrtr.ts`, #39);
   cross-replica redemption verified live and printed via the nginx `X-Upstream` header.
2. Publish the pass/fail adversarial matrix in README (stacked statements, obfuscation,
   dangerous functions, PII oracles/aliases/JSON, hard secrets, header spoofing,
   tampered/expired/swapped/cross-user `requestState`, wrong-audience JWT).
   ✅ shipped in the README (#41); every row cites the pinning test file.
3. Latency breakdown p50/p95/p99: AST parse vs EXPLAIN preflight vs execution+masking.
   ✅ `npm run bench` (`scripts/bench.ts`, #40).
4. ADRs: `001-libpg-query-wasm-over-regex.md`, `002-stateless-mrtr-hmac-request-state.md`,
   `003-catalog-backed-pii-masking-and-oracle-defense.md`.
   ✅ shipped as `docs/adr/001–003.md` (#38).
5. README + 60–90 s demo GIF; one-command quickstart.
   ✅ README polish: adversarial matrix, demo instructions, bench table, quickstart (#41).
   ✗ Demo GIF **not** produced — no honest capture tooling in the dev environment; the
   `npm run demo` output in PR #39 stands in. Follow-up: record a GIF (or asciinema) of
   the demo flow in a browser/terminal capture tool and link it from the README.

## MVP cutline (if time-boxed)

Keep: AST firewall + PG role hardening + EXPLAIN budgets + catalog PII masking + stateless
2026-07-28 MCP + HMAC MRTR + basic JWT + docker compose. Defer: Prometheus scraping, OTel
collector, multi-DB.

## Known edge cases to answer in review (know cold)

- `SELECT left(email, 3)` → blocked at AST projection layer (expressions have `tableID = 0`).
- Views/CTEs wrapping PII → column lineage tracked; tables/views allowlisted in policy.
- Why not `BEGIN READ ONLY` alone → does not stop `pg_sleep`, cross-join CPU burn, PII oracles.
- Stale planner stats → runtime backstops (`statement_timeout`, row/byte caps) remain.
- Valid-`requestState` replay → short TTL + `sub`/SQL binding + read-only + hard caps;
  optional shared nonce store for strict single-use (ADR 002).

## Timeline (solo, ~3–4 weeks)

| Week | Focus                   |
| :--- | :---------------------- |
| 1    | Phase 1 + Phase 2 core  |
| 2    | Phase 2 suite + Phase 3 |
| 3    | Phase 4 + Phase 5       |
| 4    | Phase 6 + Phase 7       |
