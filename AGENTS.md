# AGENTS.md

Single source of truth for AI coding agents and human contributors in this repository. Tool-specific configs (`.claude/`, `.mcp.json`, …) are git-ignored and must defer to this file. **Never put secrets, credentials, private URLs, or local machine paths in this file — this repo is public.**

## What this is

**queryguard-mcp** — a stateless Model Context Protocol (MCP) server that fronts read-only PostgreSQL access with defense-in-depth: a SQL AST firewall, EXPLAIN cost-budget preflight, catalog-backed PII masking, stateless human-in-the-loop approval (`requestState`), and a least-privilege Postgres role. Targets MCP spec revision `2026-07-28`.
Project docs: `ARCHITECTURE.md` (design), `PLAN.md` (roadmap), `HANDOFF.md` (state & decisions).

## Build state

Phases 1–7 landed: sandboxed DB + catalog, SQL AST firewall, EXPLAIN cost budgets + PII redactor, the stateless MCP server (three tools/resources over the 2026-07-28 protocol, `legacy: 'reject'`), MRTR `input_required` human-in-the-loop approval (HMAC-signed `requestState`, elicitation flow, two-replica cross-process verification), auth hardening (6a JWT/JWKS + scope challenges + principal-bound MRTR #34, 6b token-bucket rate limiter #35, 6c 15-field audit record + zero-dep Prometheus metrics + token-gated `GET /metrics` #36), and Phase 7 (adversarial matrix + multi-replica `demo` compose profile #39, `npm run bench` #40, ADRs 001–003 + ARCHITECTURE §9 repair #38, README matrix #41). The roadmap in `PLAN.md` is exhausted. Implementation plan: Phase 0 (bootstrap) → Phase 1 (sandboxed DB + catalog) → Phase 2 (AST firewall) → Phase 3 (cost budgets + PII redactor) → Phase 4 (stateless MCP server) → Phase 5 (MRTR) → Phase 6 (auth, rate limiting, audit, metrics) → Phase 7 (adversarial suite + demo).

## Commands

| Task                   | Command                                                                         |
| :--------------------- | :------------------------------------------------------------------------------ |
| Inspect before staging | `git status --short`, then `git diff --cached` — mandatory before every commit  |
| Secret scan            | `gitleaks detect --source . --redact` (CI runs this on every push/PR)           |
| Install (clean)        | `npm ci` (never `npm install` in CI; the lockfile is the source of truth)       |
| Lint / format check    | `npm run lint` (fix: `npm run format`)                                          |
| Typecheck              | `npm run typecheck` (strict TS, `noUncheckedIndexedAccess`)                     |
| Unit tests             | `npm test`                                                                      |
| Sandbox DB             | `docker compose up -d --wait` (Postgres :5432; `docker compose down -v` resets) |
| Integration tests      | `npm run test:integration` (needs `docker compose up -d --wait`)                |
| Build                  | `npm run build`                                                                 |
| Dependency audit       | `npm audit --audit-level=high` (CI blocks high+)                                |
| Agent-file budget      | `AGENTS.md` stays under 150 lines                                               |

## Architecture & boundaries

Planned module layout under `src/`. These dependencies are load-bearing:

- `src/mcp/` — MCP protocol surface only (server factory, tools, resources). Never touches SQL or `pg` directly.
- `src/guard/` — cost budgets, output redaction, `requestState` mint/verify. Imports `policy` and `db`, never `mcp`.
- `src/policy/` — policy schema + AST firewall. The **only** module importing `@libpg-query/parser`.
- `src/db/` — the **only** module importing `pg` (pool, catalog introspection).
- `src/auth/`, `src/observability/` — cross-cutting; no business logic.
- Dependency direction: `mcp → guard → policy → db`. Never import upward.
- `db/init/*.sql` defines the hardened sandbox. The `queryguard_ro` role settings (read-only, `statement_timeout`, column-level revokes) are invariants — never weaken them for convenience.
- Frozen/generated dirs never hand-edited: `node_modules/`, `dist/`, `coverage/`.
- Invariants: only single read-only `SELECT` statements ever reach the DB; the server is stateless (no session store — `requestState` is a signed payload echoed by the client); every result row passes the redactor before it leaves.

## Hard prohibitions

- **Don't** use `@ts-ignore`, `eslint-disable`, `test.skip`/`test.only`, or `--passWithNoTests` to make CI green. **Instead:** fix the root cause or ask. **Because:** silenced checks are how security bugs ship.
- **Don't** swallow errors (empty `catch`, floating promises). **Instead:** log via pino with context and surface the failure.
- **Don't** hand-roll SQL parsing, JWT validation, or HMAC construction. **Instead:** use `@libpg-query/parser`, the MCP SDK's auth helpers, and the SDK's `requestState` codec. **Because:** subtly wrong security primitives are worse than none.
- **Don't** log request bodies, JWTs, connection strings, or raw PII values. **Instead:** log fingerprints/hashes and masked metadata.
- **Don't** commit secrets, `.env*` files, tokens, or local paths — anywhere, including docs and examples. **Instead:** placeholders in `.env.example`.
- **Don't** add a dependency without verifying: exists on npm, legitimate maintainer history, license MIT/Apache-2.0/ISC/BSD, and the updated lockfile is committed. Call the addition out in the PR description.

## Git & PR rules

- Never commit to `main`. Work on `chore/...`, `feat/...`, `fix/...`, `sec/...` branches; one PR per plan step.
- No `--force` pushing shared branches, no `--no-verify` commits, no amending/rebasing pushed commits.
- Atomic Conventional Commits (`feat:`, `fix:`, `chore:`, `ci:`, `docs:`, `sec:`, `refactor:`, `test:`). One concern per commit.
- Always `git status` + `git diff --cached` before staging — never `git add -A` blindly; scratch files and local configs stay out.
- PRs reference the plan step, include a summary, and paste **real** verification output (see `.github/PULL_REQUEST_TEMPLATE.md`). Never merge your own PR.

## Definition of done

A task/PR is complete only when all of these hold:

1. All currently available commands above pass cleanly; raw output is pasted in the PR.
2. `gitleaks detect` reports zero findings.
3. `git diff` re-read for accidental secrets, local paths, debug output, or scratch code.
4. New conventions/commands reflected in this file (still under the 150-line budget).
5. PR open, all CI checks green, reviewer-approved.
