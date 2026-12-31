# ADR 001 — `@libpg-query/parser` (WASM) over regex for the SQL firewall

- **Status:** accepted (implemented, PR #11, #12, #14)
- **Date:** 2026-12-31
- **Context:** `ARCHITECTURE.md` §2, §3 · `PLAN.md` Phase 2

## Context

The AST firewall is the second layer of the defense-in-depth pipeline. Its job is to
parse arbitrary client-supplied SQL and reject anything that is not a single,
read-only `SELECT` (or an `EXPLAIN` of one), including the obfuscations that defeat
textual scanners: comments inside tokens, keyword-as-identifier collisions, literal
escapes, unicode tricks, `SELECT INTO` hiding in CTEs, writable CTEs, locking reads.

A regex-based (or ad-hoc tokenizer) firewall would need to reimplement enough of the
Postgres grammar to be trustworthy — which is exactly the project that fails silently
in production. Security primitives must not be built on patterns over untrusted text.

## Decision

Use `@libpg-query/parser`, the actual Postgres C parser compiled to WASM, as the only
sanctioned SQL parser in the codebase. Only `src/policy/` may import it. Validation
walks the resulting parse tree recursively:

- single statement, top-level `SelectStmt` only (`ExplainStmt` accepted only for the
  `explain_query` path with `allowExplain: true`);
- reject `intoClause`, `lockingClause`, `Insert/Update/Delete/Merge/Copy` and writable
  CTEs anywhere in the tree;
- recursive walk denying non-`public` schemas, denied tables, and denied /
  `pg_`-prefixed functions;
- PII-oracle rules (`allow_filter: false` columns) in predicate/projection-expression
  positions.

## Consequences

- Deterministic, grammar-accurate verdicts; comment/keyword obfuscation is a non-event.
- The WASM binary adds startup cost and bundle size; acceptable for a server, not for
  an edge deployment.
- Grammar version tracks the parser package, not a hand-maintained regex list; upgrades
  come with the dependency bump and its tests.
- No regex SQL firewall is permitted anywhere in the repo (module-boundary rule in
  `AGENTS.md`: only `src/policy/` may import the parser, and no alternate parser is
  introduced elsewhere).

## Alternatives considered

- **Regex / tokenizer firewall** — rejected (above).
- **postgres-query-parser / node-sql-parser** — different, incomplete grammars; results
  diverge from what Postgres actually executes.
- **Server-side `EXPLAIN` only** — catches cost, not shape; `pg_sleep`, locking reads,
  and `SELECT INTO` are not cost-budget problems.
