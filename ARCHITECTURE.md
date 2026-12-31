# ARCHITECTURE.md

Design reference for `queryguard-mcp`: a **stateless** Model Context Protocol server
(spec revision `2026-07-28`) that fronts read-only PostgreSQL access for AI agents with
independent, stacked guardrails. If one layer fails, the next still protects the database.

## 1. Posture

- **Stateless by construction.** No session store, no `Mcp-Session-Id`, fresh `McpServer`
  instance per request via a factory. Replicas are interchangeable behind a round-robin LB;
  human confirmation survives replica switches through a signed `requestState` payload.
- **Read-only by invariant.** Only single read-only `SELECT` statements ever reach Postgres,
  enforced at four independent points (see §3).
- **Least privilege at the floor.** The `queryguard_ro` Postgres role is read-only with
  statement/lock timeouts and column-level revokes, so even a full application bug cannot
  write or read hard secrets.

## 2. Defense-in-depth pipeline

```text
MCP client / agent  ──POST /mcp──▶  [1] Protocol & auth      headers, JWT (RFC 8707), rate limit
                                   [2] SQL AST firewall      libpg-query WASM: shape, functions, PII oracles, LIMIT
                                   [3] Cost-budget preflight EXPLAIN (FORMAT JSON): ALLOW / confirm / DENY
                                   [4] Output redactor       catalog OID masking, byte/row caps
                                   [5] Audit & metrics       pino JSON audit record, OTel/Prom counters
                                              │
                                              ▼
                                   PostgreSQL sandbox (queryguard_ro: read-only, timeouts, revoked columns)
```

| Layer             | Primary threats stopped                                                                                                                | Mechanism                                                                                                                            |
| :---------------- | :------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------- |
| 1 Protocol & auth | spoofed routing headers, wrong-audience tokens, floods                                                                                 | `-32020/-32021/-32022` rejections; `jose` JWT verify with `iss`/`aud`/scopes; token bucket per `(sub, tool)`                         |
| 2 AST firewall    | DDL/DML, writable CTEs, `SELECT INTO`, locking reads, stacked statements, dangerous functions, PII oracle inference, unbounded results | full Postgres grammar parse; read-only allowlist walk; `allow_filter: false` columns banned outside projections; driver-side row cap |
| 3 Cost budget     | CPU/IO exhaustion, planner surprises                                                                                                   | recursive `Plan` traversal: `rootTotalCost`, rows, Seq Scans over threshold; soft → MRTR confirm, hard → deterministic deny          |
| 4 Redactor        | PII exfiltration through aliases/expressions, oversized payloads                                                                       | `result.fields` `(tableID, columnID)` → catalog mask rules; incremental byte/row truncation                                          |
| 5 Audit           | post-incident blindness                                                                                                                | one structured record per tool call: fingerprint, verdicts, masked columns, outcome — never raw PII or tokens                        |

## 3. Module map and boundaries

```text
src/
  index.ts          entrypoint: listen, graceful shutdown
  http.ts           node:http surface: /healthz + /readyz + /metrics + MCP route + host/origin guards
  mcp/              protocol surface only (serverFactory.ts, requestState.ts)
  guard/            explain.ts, redactor.ts, queryPipeline.ts
  policy/           schema.ts (policy.yaml Zod), astFirewall.ts (ONLY parser importer), piiOracle.ts
  db/               pool.ts, catalog.ts, executor.ts (ONLY pg importer)
  auth/             jwt.ts (JWKS/RFC 8707), rateLimit.ts, context.ts
  observability/    logger.ts (pino), metrics.ts, audit.ts, requestContext.ts
```

All modules exist. `guard/queryPipeline.ts` is the shared AST -> EXPLAIN -> execute ->
redact pipeline both query tools delegate to; `mcp/requestState.ts` wires the MRTR
codec. Nothing is planned-but-absent.

Dependency direction is one-way: `mcp → guard → policy → db`. `auth` and `observability`
are cross-cutting and hold no business logic. Violating the direction (e.g. `policy` importing
`pg`, or `mcp` importing the parser) is a review-blocker.

Non-negotiable invariants:

1. `db/init/*.sql` role settings (read-only, `statement_timeout`, `lock_timeout`, column revokes)
   are security floors — never relaxed for convenience or tests.
2. Every result set passes the redactor before leaving the process.
3. The server keeps no per-client state between requests; anything that must survive a
   replica switch travels in a signed `requestState`.
4. `node_modules/`, `dist/`, `coverage/` are generated — never hand-edited.

## 4. Request lifecycle (`execute_query`)

1. HTTP: host/origin guards, then `createMcpHandler` classification. Modern envelope traffic
   (`2026-07-28`) is served; claim-less 2025-era traffic is refused (`legacy: 'reject'`);
   header/body mismatches answer `-32020`.
2. Auth: Bearer JWT verified (`iss`, `aud` RFC 8707, scopes per tool); rate bucket checked.
3. AST firewall parses and validates the SQL; returns a typed verdict plus referenced tables
   and enforced limit. Rejections are deterministic and audited.
4. Cost preflight runs `EXPLAIN (FORMAT JSON)` inside a read-only transaction; verdict:
   `ALLOW`, `NEEDS_CONFIRMATION` (soft zone), or `DENY` (hard caps).
5. `NEEDS_CONFIRMATION` + client `elicitation.form` capability → `input_required` result with
   minted `requestState`; otherwise a structured error suggesting `explain_query` or narrowing.
6. Execution: parameterized, cursor-capped fetch; rows stream through the redactor; result is
   truncated cleanly at byte/row caps with `truncated` + reason.
7. Audit record + metrics emitted; response returned.

## 5. Statelessness and MRTR

`requestState` is minted by the SDK's `createRequestStateCodec`: `v1.<b64url payload>.<b64url mac>`,
HMAC-SHA256 over a shared operator secret, TTL-bound (120s), with a `bind` tag of the verified
JWT `sub` plus the request method (Phase 6a upgraded the bind from method-only to
`JSON.stringify([sub, method])`). The payload carries only non-sensitive fields
(`{ v, sql_sha256, limit, minted_at }` - exact-argument SHA-256, stricter than canonicalized
SQL). Verification is constant-time and fail-closed; the payload is integrity-protected but readable
by the client. Retry may land on any replica; re-validation re-runs the AST firewall and hard
cost caps before execution, and the presented state must match this query's fingerprint and
enforced limit (`approval_invalid` otherwise).

## 6. PII model

Three sensitivity tiers drive both catalog masking and AST rules:

| Tier         | Examples                                        | Output                                     | Filterable                 |
| :----------- | :---------------------------------------------- | :----------------------------------------- | :------------------------- |
| Operational  | `orders.total_cents`, `status`                  | visible                                    | yes                        |
| Masked PII   | `users.email`, `users.phone`, `users.full_name` | masked/redacted                            | no (`allow_filter: false`) |
| Hard secrets | `users.password_hash`, `api_keys.secret_hash`   | denied in app AND revoked at PG role level | no                         |

Two exfiltration channels are closed independently: column references in `WHERE/GROUP BY/
ORDER BY/JOIN` predicates for `allow_filter: false` columns are rejected at the AST layer
(binary-search oracles), and output masking uses catalog OIDs so aliases
(`SELECT email AS contact`) cannot bypass it. Expressions have `tableID = 0` in `pg` results,
so slicing/encoding functions over PII columns (`left(email,3)`, `encode(...)`) are also
blocked in projections at the AST layer.

## 7. Cost-budget model

The planner tree is traversed recursively (children, CTE scans, subplans) collecting
`rootTotalCost`, root/plan rows, and Seq Scans above `block_seq_scan_over_rows`. Verdicts:
below all soft thresholds → `ALLOW`; over soft but under hard → `NEEDS_CONFIRMATION`;
over hard caps → `DENY`. Because planner estimates can be stale, runtime backstops remain
mandatory: `statement_timeout`, cursor row cap, byte cap. Hints (missing indexes on filtered
columns) come from the catalog and surface in `explain_query` output.

## 8. Technology choices

| Choice                        | Rationale                                                                                    |
| :---------------------------- | :------------------------------------------------------------------------------------------- |
| `@libpg-query/parser` (WASM)  | Real Postgres C grammar; no regex brittleness; no node-gyp                                   |
| `pg` driver `result.fields`   | `(tableID, columnID)` survives aliasing — the only alias-proof masking source                |
| SDK `createRequestStateCodec` | Constant-time, TTL, bind-tag signing already implemented and reviewed upstream               |
| `jose` + SDK bearer helpers   | Standard JWT/JWKS; RFC 8707 audience binding; SDK maps failures to proper 401/403 challenges |
| `@modelcontextprotocol/node`  | Official minimal Node adapter: `toNodeHandler`, host/origin guards                           |
| Biome / Vitest 5 / pino       | Fast single-tool lint+format; projects-based test split; structured JSON logs with redaction |

## 9. Observability

One pino JSON audit record per tool/resource call, emitted on a dedicated
`queryguard-audit` instance (not gated by `LOG_LEVEL`, same redaction paths):
`ts, trace_id, sub, method, tool, sql_fingerprint, tables, ast_verdict, explain_cost,
budget_verdict, mrtr_used, masked_columns, row_count, duration_ms, outcome`. `trace_id` comes
from a bounded `x-request-id` (`^[A-Za-z0-9._-]{1,128}# ARCHITECTURE.md

Design reference for `queryguard-mcp`: a **stateless** Model Context Protocol server
(spec revision `2026-07-28`) that fronts read-only PostgreSQL access for AI agents with
independent, stacked guardrails. If one layer fails, the next still protects the database.

## 1. Posture

- **Stateless by construction.** No session store, no `Mcp-Session-Id`, fresh `McpServer`
  instance per request via a factory. Replicas are interchangeable behind a round-robin LB;
  human confirmation survives replica switches through a signed `requestState` payload.
- **Read-only by invariant.** Only single read-only `SELECT` statements ever reach Postgres,
  enforced at four independent points (see §3).
- **Least privilege at the floor.** The `queryguard_ro` Postgres role is read-only with
  statement/lock timeouts and column-level revokes, so even a full application bug cannot
  write or read hard secrets.

## 2. Defense-in-depth pipeline

```text
MCP client / agent  ──POST /mcp──▶  [1] Protocol & auth      headers, JWT (RFC 8707), rate limit
                                   [2] SQL AST firewall      libpg-query WASM: shape, functions, PII oracles, LIMIT
                                   [3] Cost-budget preflight EXPLAIN (FORMAT JSON): ALLOW / confirm / DENY
                                   [4] Output redactor       catalog OID masking, byte/row caps
                                   [5] Audit & metrics       pino JSON audit record, OTel/Prom counters
                                              │
                                              ▼
                                   PostgreSQL sandbox (queryguard_ro: read-only, timeouts, revoked columns)
```

| Layer             | Primary threats stopped                                                                                                                | Mechanism                                                                                                                            |
| :---------------- | :------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------- |
| 1 Protocol & auth | spoofed routing headers, wrong-audience tokens, floods                                                                                 | `-32020/-32021/-32022` rejections; `jose` JWT verify with `iss`/`aud`/scopes; token bucket per `(sub, tool)`                         |
| 2 AST firewall    | DDL/DML, writable CTEs, `SELECT INTO`, locking reads, stacked statements, dangerous functions, PII oracle inference, unbounded results | full Postgres grammar parse; read-only allowlist walk; `allow_filter: false` columns banned outside projections; driver-side row cap |
| 3 Cost budget     | CPU/IO exhaustion, planner surprises                                                                                                   | recursive `Plan` traversal: `rootTotalCost`, rows, Seq Scans over threshold; soft → MRTR confirm, hard → deterministic deny          |
| 4 Redactor        | PII exfiltration through aliases/expressions, oversized payloads                                                                       | `result.fields` `(tableID, columnID)` → catalog mask rules; incremental byte/row truncation                                          |
| 5 Audit           | post-incident blindness                                                                                                                | one structured record per tool call: fingerprint, verdicts, masked columns, outcome — never raw PII or tokens                        |

## 3. Module map and boundaries

```text
src/
  index.ts          entrypoint: listen, graceful shutdown
  http.ts           node:http surface: /healthz + /readyz + /metrics + MCP route + host/origin guards
  mcp/              protocol surface only (serverFactory.ts, requestState.ts)
  guard/            explain.ts, redactor.ts, queryPipeline.ts
  policy/           schema.ts (policy.yaml Zod), astFirewall.ts (ONLY parser importer), piiOracle.ts
  db/               pool.ts, catalog.ts, executor.ts (ONLY pg importer)
  auth/             jwt.ts (JWKS/RFC 8707), rateLimit.ts, context.ts
  observability/    logger.ts (pino), metrics.ts, audit.ts, requestContext.ts
```

All modules exist. `guard/queryPipeline.ts` is the shared AST -> EXPLAIN -> execute ->
redact pipeline both query tools delegate to; `mcp/requestState.ts` wires the MRTR
codec. Nothing is planned-but-absent.

Dependency direction is one-way: `mcp → guard → policy → db`. `auth` and `observability`
are cross-cutting and hold no business logic. Violating the direction (e.g. `policy` importing
`pg`, or `mcp` importing the parser) is a review-blocker.

Non-negotiable invariants:

1. `db/init/*.sql` role settings (read-only, `statement_timeout`, `lock_timeout`, column revokes)
   are security floors — never relaxed for convenience or tests.
2. Every result set passes the redactor before leaving the process.
3. The server keeps no per-client state between requests; anything that must survive a
   replica switch travels in a signed `requestState`.
4. `node_modules/`, `dist/`, `coverage/` are generated — never hand-edited.

## 4. Request lifecycle (`execute_query`)

1. HTTP: host/origin guards, then `createMcpHandler` classification. Modern envelope traffic
   (`2026-07-28`) is served; claim-less 2025-era traffic is refused (`legacy: 'reject'`);
   header/body mismatches answer `-32020`.
2. Auth: Bearer JWT verified (`iss`, `aud` RFC 8707, scopes per tool); rate bucket checked.
3. AST firewall parses and validates the SQL; returns a typed verdict plus referenced tables
   and enforced limit. Rejections are deterministic and audited.
4. Cost preflight runs `EXPLAIN (FORMAT JSON)` inside a read-only transaction; verdict:
   `ALLOW`, `NEEDS_CONFIRMATION` (soft zone), or `DENY` (hard caps).
5. `NEEDS_CONFIRMATION` + client `elicitation.form` capability → `input_required` result with
   minted `requestState`; otherwise a structured error suggesting `explain_query` or narrowing.
6. Execution: parameterized, cursor-capped fetch; rows stream through the redactor; result is
   truncated cleanly at byte/row caps with `truncated` + reason.
7. Audit record + metrics emitted; response returned.

## 5. Statelessness and MRTR

`requestState` is minted by the SDK's `createRequestStateCodec`: `v1.<b64url payload>.<b64url mac>`,
HMAC-SHA256 over a shared operator secret, TTL-bound (120s), with a `bind` tag of the verified
JWT `sub` plus the request method (Phase 6a upgraded the bind from method-only to
`JSON.stringify([sub, method])`). The payload carries only non-sensitive fields
(`{ v, sql_sha256, limit, minted_at }` - exact-argument SHA-256, stricter than canonicalized
SQL). Verification is constant-time and fail-closed; the payload is integrity-protected but readable
by the client. Retry may land on any replica; re-validation re-runs the AST firewall and hard
cost caps before execution, and the presented state must match this query's fingerprint and
enforced limit (`approval_invalid` otherwise).

## 6. PII model

Three sensitivity tiers drive both catalog masking and AST rules:

| Tier         | Examples                                        | Output                                     | Filterable                 |
| :----------- | :---------------------------------------------- | :----------------------------------------- | :------------------------- |
| Operational  | `orders.total_cents`, `status`                  | visible                                    | yes                        |
| Masked PII   | `users.email`, `users.phone`, `users.full_name` | masked/redacted                            | no (`allow_filter: false`) |
| Hard secrets | `users.password_hash`, `api_keys.secret_hash`   | denied in app AND revoked at PG role level | no                         |

Two exfiltration channels are closed independently: column references in `WHERE/GROUP BY/
ORDER BY/JOIN` predicates for `allow_filter: false` columns are rejected at the AST layer
(binary-search oracles), and output masking uses catalog OIDs so aliases
(`SELECT email AS contact`) cannot bypass it. Expressions have `tableID = 0` in `pg` results,
so slicing/encoding functions over PII columns (`left(email,3)`, `encode(...)`) are also
blocked in projections at the AST layer.

## 7. Cost-budget model

The planner tree is traversed recursively (children, CTE scans, subplans) collecting
`rootTotalCost`, root/plan rows, and Seq Scans above `block_seq_scan_over_rows`. Verdicts:
below all soft thresholds → `ALLOW`; over soft but under hard → `NEEDS_CONFIRMATION`;
over hard caps → `DENY`. Because planner estimates can be stale, runtime backstops remain
mandatory: `statement_timeout`, cursor row cap, byte cap. Hints (missing indexes on filtered
columns) come from the catalog and surface in `explain_query` output.

## 8. Technology choices

| Choice                        | Rationale                                                                                    |
| :---------------------------- | :------------------------------------------------------------------------------------------- |
| `@libpg-query/parser` (WASM)  | Real Postgres C grammar; no regex brittleness; no node-gyp                                   |
| `pg` driver `result.fields`   | `(tableID, columnID)` survives aliasing — the only alias-proof masking source                |
| SDK `createRequestStateCodec` | Constant-time, TTL, bind-tag signing already implemented and reviewed upstream               |
| `jose` + SDK bearer helpers   | Standard JWT/JWKS; RFC 8707 audience binding; SDK maps failures to proper 401/403 challenges |
| `@modelcontextprotocol/node`  | Official minimal Node adapter: `toNodeHandler`, host/origin guards                           |
| Biome / Vitest 5 / pino       | Fast single-tool lint+format; projects-based test split; structured JSON logs with redaction |

## 9. Observability

) bound via `AsyncLocalStorage`; `sub` is
the verified principal or `anon`. No SQL text, bind parameters, PII, or tokens are recorded -
fingerprints and verdicts only. Metrics are a zero-dependency Prometheus registry (text format
0.0.4) scraped from `GET /metrics`, which 404s unless a `METRICS_TOKEN` is configured and then
requires `Authorization: Bearer <token>` (SHA-256 + `timingSafeEqual` compare); the route is
never rate limited. Series: `queryguard_requests_total{tool,verdict}`,
`queryguard_explain_cost` (histogram), `queryguard_ast_blocks_total{rule}`,
`queryguard_mrtr_total{outcome}` (`elicited|approved|rejected|invalid|insufficient_scope`).
Counters are process-local (stateless fleet) - scrape each replica. `/healthz` liveness;
`/readyz` Postgres ping (Phase 1).

## 10. Out of scope for v1

Multi-database support (MySQL etc.), Redis-backed rate limiting / nonce stores, encrypted
(`AEAD`) `requestState` mode, sessionful (stateful) MCP mode, Prometheus collector containers.
