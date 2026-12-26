# HANDOFF.md

Point-in-time context for humans and agents picking up this repository.
Rules live in [`AGENTS.md`](AGENTS.md) · design in [`ARCHITECTURE.md`](ARCHITECTURE.md) ·
roadmap in [`PLAN.md`](PLAN.md) · vulnerability reporting in [`SECURITY.md`](SECURITY.md).
Update this file whenever project state changes materially; it is a log, not a rulebook.

_Last updated: 2026-12-26; Phase 1a merged (PR #6); Phase 1b catalog PR open._

## 1. Current state

| Item                             | State                                                                                                                                                                                      |
| :------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repo                             | public, MIT, `main` protected by ruleset `default` (PRs required, linear history, no force-push, required checks)                                                                          |
| Phase −1 (repo hardening)        | merged — PR #1: gitleaks CI, hygiene job, governance files, `AGENTS.md`                                                                                                                    |
| Step 1 (bootstrap)               | merged — PR #2: toolchain + lockfile, CI build/audit gates, smoke test                                                                                                                     |
| Docs (HANDOFF/ARCHITECTURE/PLAN) | merged — PR #4 (replaced closed #3)                                                                                                                                                        |
| Phase 1 (sandboxed DB + catalog) | in progress — 1a DB sandbox merged (PR #6); 1b catalog introspection in review; 1c policy schema next                                                                                      |
| Required CI contexts on `main`   | `Secret scan (gitleaks)`, `Repo hygiene`, `Build verify`, `Dependency audit`                                                                                                               |
| Local env                        | Windows + PowerShell, Node 22.17; `gitleaks` is not on PATH; a release binary is downloaded into the approved temp dir when needed (CI is the authoritative gate)                          |
| GitHub admin settings            | private vuln reporting ON; Dependabot alerts + security updates ON; secret scanning + push protection ON; wiki OFF; non-provider patterns + validity checks still OFF (optional hardening) |

## 2. Decision log

- **2026-12-23** — MIT license; public repo; author email = GitHub noreply.
- **2026-12-25** — Phase −1 scope: SHA-pinned actions, gitleaks, Dependabot with 7-day cooldown, `permissions: contents: read`.
- **2026-12-25** — MCP HTTP adapter: `@modelcontextprotocol/node` wrapping core `createMcpHandler`, configured `legacy: 'reject'` (strict 2026-07-28; 2025-era traffic refused).
- **2026-12-25** — Linter: Biome (not ESLint). TypeScript pinned `^5.9.3`; registry `latest` is the 7.x native line — deliberate hold, revisit as an upgrade candidate.
- **2026-12-25** — `LIMIT` enforcement: `pg` cursor row cap (fetch `max_row_limit + 1`, truncate, kill cursor). NOT SQL wrapping or deparser rewriting (duplicate-column and ORDER-BY hazards).
- **2026-12-25** — MRTR `requestState`: SDK `createRequestStateCodec` (HMAC-SHA256, TTL, `bind`), not hand-rolled HMAC. Codec is signed, NOT encrypted — payload must never contain secrets or PII.
- **2026-12-25** — GitHub rulesets API in this environment: `PATCH /rulesets/{id}` returns 404; use `PUT` with the full ruleset body.
- **2026-12-26** — Docs PR #3 superseded by #4: squash-merging #2 invalidated the stacked branch's merge-base (18-file diff surface). Fix = fresh branch off main + cherry-picks; no rebasing of pushed commits (AGENTS.md rule).
- **2026-12-26** — `/readyz` (Postgres ping) owned by Phase 1 (where the pg pool first exists); PLAN Phase 6 and ARCHITECTURE §9 aligned.
- **2026-12-26** — Phase 1a merged (PR #6). Hard-secret columns use column-scoped grants; a table-level `SELECT` plus `REVOKE (column)` does not revoke anything.
- **2026-12-26** — Catalog PII classification is injected as `resolvePiiRule`; `src/db` must not import `src/policy`, so Phase 1c supplies the resolver from `db/policy.yaml`.
- **2026-12-26** — PR #5 superseded by #6 after `main` advanced (docs #4 merged); fresh branch + cherry-picks, same rule as #3→#4.
- **2026-12-26** — PR #7 verified against current main `c5f07e5` (Phase 1a merge); its merge base is already current, so no rebase was needed. Refresh from a fresh off-main branch + cherry-picks only if `main` advances.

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

## 4. Verification gate (run before every PR)

Per `AGENTS.md` → Commands. Minimum: `npm run lint`, `npm run typecheck`, `npm test`,
`npm audit --audit-level=high`, `gitleaks detect --source . --redact`. Raw output goes in the PR.

## 5. Next steps, in order

1. **Phase 1** (three PRs; `PLAN.md`):
   a. ✅ DB sandbox — merged (PR #6): role, schema, seed, integration proof, `/readyz`.
   b. 🚧 Catalog introspection — current PR, based on current main `c5f07e5` (Phase 1a merge): `(oid, attnum)` column map + table metadata, TTL refresh. No rebase needed; refresh only if `main` advances.
   c. ⏳ Policy schema + loader — `src/policy/schema.ts` + `db/policy.yaml` (next after 1b review).
2. **Phase 2** AST firewall (three PRs) on `@libpg-query/parser` 18.x WASM, including the 40+ case adversarial suite.
3. Open follow-ups: enable secret-scanning non-provider patterns + validity checks (admin UI);
   decide review policy (ruleset currently requires 0 approving reviews); TypeScript 7 upgrade evaluation;
   MRTR replay nonce store (ADR 002 candidate).

## 6. Pointers

- SDK v2 docs: https://ts.sdk.modelcontextprotocol.io/v2/ · spec: https://modelcontextprotocol.io/specification/2026-07-28
- Postgres parser grammar: `@libpg-query/parser` (Postgres C parser compiled to WASM)
- Never file public issues for vulnerabilities — see `SECURITY.md`.
