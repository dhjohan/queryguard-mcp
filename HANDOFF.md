# HANDOFF.md

Point-in-time context for humans and agents picking up this repository.
Rules live in [`AGENTS.md`](AGENTS.md) · design in [`ARCHITECTURE.md`](ARCHITECTURE.md) ·
roadmap in [`PLAN.md`](PLAN.md) · vulnerability reporting in [`SECURITY.md`](SECURITY.md).
Update this file whenever project state changes materially; it is a log, not a rulebook.

_Last updated: 2026-12-29 — Phase 2a + 2b + 2c + Phase 3a + Phase 3b merged (PR #11, #12, #14, #16, #17) with docs syncs (PR #13, #15, #18). The firewall enforces single-statement SELECT shape, schema/table/function rules, PII predicate/expression oracles, and CTE/subquery lineage; the Phase 2c adversarial suite is pinned in `tests/unit/adversarial.test.ts`; `src/guard/explain.ts` (EXPLAIN cost preflight) and `src/guard/redactor.ts` (OID-based PII masking + truncation) are in place. Next: Phase 3c (fixtures + unit tests)._

## 1. Current state

| Item                              | State                                                                                                                                                                                                                                                      |
| :-------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repo                              | public, MIT, `main` protected by ruleset `default` (PRs required, linear history, no force-push, required checks)                                                                                                                                          |
| Phase −1 (repo hardening)         | merged — PR #1: gitleaks CI, hygiene job, governance files, `AGENTS.md`                                                                                                                                                                                    |
| Step 1 (bootstrap)                | merged — PR #2: toolchain + lockfile, CI build/audit gates, smoke test                                                                                                                                                                                     |
| Docs (HANDOFF/ARCHITECTURE/PLAN)  | merged — PR #4 (replaced closed #3); later syncs #13, #15, #18 (#8 closed as superseded)                                                                                                                                                                   |
| Phase 1 (sandboxed DB + catalog)  | ✅ complete — 1a DB sandbox (PR #6); 1b catalog introspection (PR #7); 1c policy schema + loader (PR #10)                                                                                                                                                  |
| Phase 2 (SQL AST firewall)        | ✅ complete — 2a core validation (PR #11); 2b PII oracle + CTE lineage (PR #12); 2c adversarial suite (PR #14)                                                                                                                                             |
| Phase 3 (cost budgets + redactor) | ⏳ 3a EXPLAIN preflight (PR #16); 3b redactor (PR #17); 3c fixtures + unit tests pending                                                                                                                                                                   |
| Open pull requests                | none — Phase 3a/3b docs sync (PR #18) merged; Phase 3c branch not yet opened                                                                                                                                                                               |
| Required CI contexts on `main`    | `Secret scan (gitleaks)`, `Repo hygiene`, `Build verify`, `Dependency audit`, and `Integration tests (Postgres)` — all five now produced by `ci.yml`; the last since PR #9 (compose sandbox + `npm run test:integration` on every PR), which unblocked #7. |
| Local env                         | Windows + PowerShell, Node 22.17; `gitleaks` is not on PATH; a release binary is downloaded into the approved temp dir when needed (CI is the authoritative gate)                                                                                          |
| GitHub admin settings             | private vuln reporting ON; Dependabot alerts + security updates ON; secret scanning + push protection ON; wiki OFF; non-provider patterns + validity checks still OFF (optional hardening)                                                                 |

## 2. Decision log

- **2026-12-23** — MIT license; public repo; author email = GitHub noreply.
- **2026-12-25** — Phase −1 scope: SHA-pinned actions, gitleaks, Dependabot with 7-day cooldown, `permissions: contents: read`.
- **2026-12-25** — MCP HTTP adapter: `@modelcontextprotocol/node` wrapping core `createMcpHandler`, configured `legacy: 'reject'` (strict 2026-07-28; 2025-era traffic refused).
- **2026-12-25** — Linter: Biome (not ESLint). TypeScript pinned `^5.9.3`; registry `latest` is the 7.x native line — deliberate hold, revisit as an upgrade candidate.
- **2026-12-25** — `LIMIT` enforcement: `pg` cursor row cap (fetch `max_row_limit + 1`, truncate, kill cursor). NOT SQL wrapping or deparser rewriting (duplicate-column and ORDER-BY hazards).
- **2026-12-25** — MRTR `requestState`: SDK `createRequestStateCodec` (HMAC-SHA256, TTL, `bind`), not hand-rolled HMAC. Codec is signed, NOT encrypted — payload must never contain secrets or PII.
- **2026-12-25** — GitHub rulesets API in this environment: `PATCH /rulesets/{id}` returns 404; use `PUT` with the full ruleset body.
- **2026-12-26** — Docs PR #3 superseded by #4: squash-merging #2 invalidated the stacked branch's merge-base (18-file diff surface). Fix = fresh branch off main + cherry-picks; no rebasing of pushed commits (AGENTS.md rule).
- **2026-12-26** — `/readyz` (Postgres ping) owned by Phase 1 (where the pg pool first exists); shipped in PR #6 with an injected probe closure so the unit suite can assert 503 without a database. PLAN Phase 6 and ARCHITECTURE §9 aligned.
- **2026-12-26** — Phase 1a merged (PR #6, 20:30Z). Hard-secret columns use column-scoped grants; a table-level `SELECT` plus `REVOKE (column)` does not revoke anything. Seed: 10k users, 250k orders, 50k audit events, 500 API keys; `audit_events(event_type)` deliberately unindexed so EXPLAIN shows a real seq scan.
- **2026-12-26** — Catalog PII classification is injected as `resolvePiiRule`; `src/db` must not import `src/policy`, so Phase 1c supplies the resolver from `db/policy.yaml`. `createCatalog` uses a TTL snapshot (default 60s), coalesces concurrent refreshes, and keeps the last good snapshot when a refresh fails.
- **2026-12-26** — Phase 1a PR #5 closed/superseded by #6 after `main` advanced (docs #4 merged): fresh branch + cherry-picks, same rule as #3→#4.
- **2026-12-26** — PR #7 verified against current main `c5f07e5` (Phase 1a merge); its merge base is already current, so no rebase was needed. Refresh from a fresh off-main branch + cherry-picks only if `main` advances.
- **2026-12-27** — Docs PR #8 (HANDOFF sync) closed as superseded by #7: both branches edit `HANDOFF.md`, so merging #8 first would squash-invalidate #7's merge-base (the #3→#4 / #5→#6 hazard). #8's richer content is folded into #7's HANDOFF — one canonical doc, no conflict.
- **2026-12-27** — Blocker: ruleset `default` requires an `Integration tests (Postgres)` status context, but `ci.yml` has no such job, so the check never runs and PR #7 sits `BLOCKED` (mergeable, 0 reviews required). PR #6 merged before this context was added. Resolution (own PR): (a) add an integration CI job running `npm run test:integration` against the docker sandbox, or (b) drop the required context until CI can produce it. Do not silently weaken the gate.
- **2026-12-28** — Blocker resolved via option (a), PR #9: `ci.yml` gained an `Integration tests (Postgres)` job (`docker compose up -d --wait` + `npm run test:integration` against the canonical compose sandbox, explicit `DATABASE_URL`, failure-log dump). Deliberately workflow-only — no HANDOFF edits while #7 was open (the #7/#8 same-file hazard). The gate was satisfied, not weakened.
- **2026-12-28** — PR #7 merged after `gh pr update-branch` (merge of main; zero file overlap with PR #9). The catalog integration suite ran in CI for the first time under the new job.
- **2026-12-28** — Phase 1c (PR #10) shape decisions: `db/policy.yaml` is the single source of truth, validated by strict Zod schemas (unknown keys rejected — typos in a security file must fail loudly, not silently weaken); PII strategy enum closed to `mask_email | mask_phone | initials | redact_full | hard_deny` (resolves PLAN vs PR #7 test-name drift; Phase 3 redactor implements exactly this set); every PII rule must set `allow_filter: false` (predicate-oracle defense, ARCHITECTURE §6 — a filterable column simply gets no rule); verdict matrix is an ordered first-match-wins rule list ending in a catch-all ALLOW, evaluated fail-closed (DENY); budgets sized against the seed (`block_seq_scan_over_rows: 100000` < orders 250k, so full scans of the biggest table deny while indexed access and smaller-table scans pass).
- **2026-12-28** — Review policy: solo maintainer merges own PRs; the ruleset intentionally requires 0 approving reviews. AGENTS.md "never merge your own PR" stands for contributors; this is the documented exception.
- **2026-12-28** — Phase 2b decisions: (1) bare PII projection is **allowed** — PostgreSQL resolves it to the base-table OID even through CTEs/subquery/star/alias/rename/MATERIALIZED (verified empirically), so the redactor can mask it; only expressions (`tableID = 0`) and whole-row references are rejected at the AST. (2) `COERCE_SQL_SYNTAX` calls (e.g. `substring(... from ... for ...)`) carry a grammar-synthesized `pg_catalog` prefix — not a schema reference — so they are not schema-checked; explicit `pg_catalog.<fn>` calls still deny at the schema rule. (3) Rejected PII rules are surfaced through the same verdict surface (`pii_predicate_oracle` / `pii_projection_expression`) as 2a rules. (4) View lineage is deferred — the firewall has no catalog; the sandbox defines no views (ADR 003).
- **2026-12-28** — Phase 2c decisions: (1) bare PII column projections through a subquery (e.g. `SELECT * FROM (SELECT password_hash FROM users) sub`) remain **allowed** — the redactor masks by OID, same as top-level projections; only scalar/subquery-in-expression and whole-row positions (`(SELECT <pii> ...)`, `json_agg(u)`, `row_to_json(u)`, `to_jsonb(u)`, `count(u)`) are rejected as `pii_projection_expression`. (2) Ordinal `ORDER BY 2` does not name a column and is allowed; `ORDER BY <pii column>` still denies via `pii_predicate_oracle`. (3) `SELECT ... INTO ...` is a parse error in the raw grammar (verdict `parse_error`). (4) Correct CTE `MATERIALIZED` syntax is `WITH t AS MATERIALIZED (SELECT ...)`; `WITH MATERIALIZED t AS (...)` is a syntax error. (5) Comment obfuscation is lexical only: a `;` inside a comment does not create a second statement, but a real second statement still denies (`multiple_statements`).
- **2026-12-28** — Phase 3a (PR #16) decisions: (1) `EXPLAIN (FORMAT JSON)` rows are `{ 'QUERY PLAN': [ { Plan: node } ] }`; node fields use spaces (`"Node Type"`, `"Total Cost"`, `"Plan Rows"`); children are in `Plans`. (2) Metrics: rootTotalCost = root `"Total Cost"`, rows = root `"Plan Rows"`, seqScanRows = max `"Plan Rows"` over all `Seq Scan` nodes (0 if none). (3) The preflight runs on a dedicated connection inside `BEGIN READ ONLY` + `SET LOCAL statement_timeout = <policy.limits.statement_timeout_ms>`; the client is released in `finally`. (4) Index hints: filtered columns of Seq Scans (simple `col = …/comparison/IN/…/ANY` patterns) missing from catalog indexes are reported; complex filter expressions are not decomposed (documented heuristic).
- **2026-12-28** — Phase 3b (PR #17) decisions: (1) Mask formats: `mask_email` → first char of local part + `***` + `@domain`; `mask_phone` → `***-***-XXXX` (last 4 kept); `initials` → first character of each whitespace token; `redact_full` → `[redacted]`. Null values pass through; non-string values pass through for mask strategies but redact_full redacts any non-null. (2) Truncation is incremental: row cap (`max_row_limit`) first, then byte cap (`max_result_bytes`) dropping trailing rows until the serialized payload fits; `truncation_reason` is `row_cap` or `byte_cap` (byte_cap wins if both apply). (3) A `hard_deny` column with a live value throws `RedactorPanicError` (the role revokes hard secrets, so this indicates a pipeline bug).

## 3. Gotchas learned the hard way

- **SDK protocol constants:** in `@modelcontextprotocol/server` 2.6.0, `LATEST_PROTOCOL_VERSION === '2025-11-25'` and `SUPPORTED_PROTOCOL_VERSIONS` lists 2025-era revisions only. The 2026-07-28 revision is the per-request **envelope** path served by `createMcpHandler`; classify with `isLegacyRequest` / `classifyInboundRequest`. Do not assert on header-version constants for the modern path.
- **Strict-mode type bridge:** `@modelcontextprotocol/node`'s duck-typed `NodeIncomingMessageLike` is stricter than `node:http` under `exactOptionalPropertyTypes`. `src/http.ts` bridges field-by-field (`toAdapterRequest`). Never "fix" this with casts or suppressions.
- **Biome 2.6:** `linter.rules.recommended` is deprecated → `rules.preset: "recommended"`. Import-name sorting and markdown table formatting come from assist/formatter actions; `npm run format` normalizes, CI `lint` only checks.
- **Vitest 5:** project split via `test.projects` (inline configs), not the old `workspaces` field.
- **PowerShell:** no `||` / `&&` chaining; native commands writing to stderr surface as errors even on success — trust `$LASTEXITCODE`. `gh pr checks <n> --watch --interval 15` is the reliable CI wait.
- **Smoke test posture:** it asserts behavior (healthz 200; claim-less 2025-era `initialize` rejected with 400 + JSON-RPC error), not protocol-version string equality — see decision log above.
- **Squash-merge breaks stacked PRs:** merging a PR with squash leaves descendant branches' merge-base stale; their diff surfaces re-include the merged content. Replace such branches from a fresh off-main branch instead of rebasing pushed commits.
- **Catalog metadata vs column privileges:** `pg_catalog`/`pg_attribute` are readable, so the catalog lists `password_hash`/`secret_hash` even though `queryguard_ro` cannot SELECT them. That is intended; masking uses OIDs, not values.
- **`pg` bigint/array parsing:** `reltuples`/`size_bytes` arrive as strings (coerce with `Number`); `array_agg` over `name` needs an explicit `::text[]` cast or node-postgres returns an array literal string.
- **Generated `dist/` and local lint:** `biome ci .` includes `dist/`; stale build output can fail local formatting even when `src/` is clean. CI lints before build on a fresh checkout, and `dist/` is gitignored — clear/regenerate it when a local lint failure is dist-only.
- **`gh pr merge` moves the local checkout:** merging with `gh pr merge --squash --delete-branch` can leave the local checkout on `main` (fast-forwarded to origin/main), so a subsequent commit silently lands on `main` — a hard AGENTS.md violation. Always run `git status -sb` (or `git branch --show-current`) before committing. If it happens: `git branch <feature>` at HEAD, `git reset --hard origin/main`, `git checkout <feature>`, then push. Hit twice while landing #16–#18 (the Phase 3b code commit and the Phase 3 docs-sync commit).

## 4. Verification gate (run before every PR)

Per `AGENTS.md` → Commands. Minimum: `npm run lint`, `npm run typecheck`, `npm test`,
`npm audit --audit-level=high`, `gitleaks detect --source . --redact`. Integration
(needs the sandbox): `docker compose up -d --wait`, then `npm run test:integration` —
CI runs it on every PR since #9, but run it locally too; the suite fails fast with a
clear error if `:5432` is unreachable. Raw output goes in the PR.

## 5. Next steps, in order

1. **Phase 2** AST firewall (three PRs; `PLAN.md`) — 2a ✅ (PR #11), 2b ✅ (PR #12), 2c ✅ (PR #14):
   a. Core validation — ✅ done (PR #11).
   b. PII oracle + limits — ✅ done (PR #12): bare PII projections allowed (OID-maskable);
   predicate/expression oracles rejected; CTE/subquery lineage via target-list analysis.
   c. Adversarial unit suite (40+ cases) plus legitimate complex analytics that pass — ✅ done (PR #14).
2. **Phase 3** cost budgets + redactor: 3a EXPLAIN preflight ✅ (PR #16) —
   `src/guard/explain.ts` (recursive `Plan` traversal, verdict via the Phase 1c
   `evaluateBudgetVerdict` matrix, `BEGIN READ ONLY` + `SET LOCAL statement_timeout`);
   3b redactor ✅ (PR #17) — `src/guard/redactor.ts` (`result.fields` OID lookup →
   the Phase 1c strategy enum, mask strategies, row/byte truncation);
   3c fixtures + unit tests pending — next up.
3. **Phase 4** stateless MCP server (tools/resources; `PLAN.md`) — pending, starts after Phase 3c.
4. Open follow-ups: enable secret-scanning non-provider patterns + validity checks (admin UI);
   TypeScript 7 upgrade evaluation; MRTR replay nonce store (ADR 002 candidate).

## 6. Pointers

- SDK v2 docs: https://ts.sdk.modelcontextprotocol.io/v2/ · spec: https://modelcontextprotocol.io/specification/2026-07-28
- Postgres parser grammar: `@libpg-query/parser` (Postgres C parser compiled to WASM)
- Never file public issues for vulnerabilities — see `SECURITY.md`.
