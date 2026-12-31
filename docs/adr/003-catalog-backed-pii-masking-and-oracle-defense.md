# ADR 003 — Catalog-backed PII masking with oracle defense

- **Status:** accepted (implemented, PR #12, #14, #17, #20, #25) · views deferred
- **Date:** 2026-12-31
- **Context:** `ARCHITECTURE.md` §6 · `PLAN.md` Phase 2/3

## Context

Masked-PII columns (`users.email`, `users.phone`, `users.full_name`) must not leave the
process in the clear, and an attacker with `SELECT`-only access must not be able to
extract them byte-by-byte by filtering on them (`WHERE email LIKE 'a%'` — binary-search
oracle). Two independent holes must be closed: **output** (values returned to the
client) and **inference** (predicates that leak via result cardinality).

## Decision

1. **Catalog OIDs as the masking key.** `pg` exposes `(tableID, columnID)` per output
   field, which survives aliases (`SELECT email AS contact`), subqueries, CTEs and
   `SELECT *`. A TTL-refreshed catalog (`src/db/catalog.ts`, 60 s default) maps OIDs →
   `{ schema, table, column, strategy }` from `information_schema`/`pg_catalog`.
   Redaction strategies: `mask_email`, `mask_phone`, `initials`, `redact_full`,
   `hard_deny` (panic guard only).
2. **Expressions have `tableID = 0`.** Projection expressions over PII
   (`left(email, 3)`, `encode(...)`, `row_to_json(u)`) are therefore unmaskable by OID;
   they are rejected at the AST layer as `pii_projection_expression`.
3. **Oracle defense.** Every PII rule sets `allow_filter: false` (enforced by the
   policy schema). References to `allow_filter: false` columns in
   `WHERE/HAVING/GROUP BY/ORDER BY/JOIN` predicates — and in the positions enumerated by
   the #20 remediation (set-op branches carrying PII, `SubLink` LHS, `JSON_TABLE`/
   `XMLTABLE`/`VALUES` inputs, NATURAL JOINs with a PII operand, ordinal/alias
   resolution onto PII targets) — are rejected as `pii_predicate_oracle`.
   Bare PII projections are **allowed**: PostgreSQL resolves them to the base-table OID,
   so the redactor can mask them; only expressions and whole-row references are
   rejected.
4. **Hard secrets** are additionally column-revoked at the role level
   (`db/init/01_roles.sql`); app-layer rules are the second, not the first, line.
5. **Audit** records masked column names only (`users.email`), never values or SQL.

## Consequences

- Aliases, subqueries, CTEs (inlined or materialized) and `*` are non-issues for output
  masking — the OID is the identity.
- The firewall must track lineage (CTEs vs subquery aliases, ordinals, output aliases,
  star projections); this is the subtlest code in `src/policy/` and carries the largest
  test suite. A miss fails closed via the redactor panic / `hard_deny` backstop only
  for hard secrets; masked-PII misses are visible in tests, not silently masked.
- Views are **not** introspected for lineage — the sandbox defines none. If views are
  added to the allowlist later, lineage tracking must be extended first.
- Masking is per-column; there is no row-level security model (multi-tenancy is the
  application's concern, not this layer's).
- Planner statistics do not affect OID bindings, only cost verdicts (§7).

## Alternatives considered

- **Column-name matching** — bypassed by aliases; rejected.
- **Whole-row deny for any PII-touching query** — breaks legitimate analytics
  (`SELECT count(*) FROM users`); rejected.
- **Session-level `row_security` / RLAC** — a different threat model (row visibility,
  not column masking); orthogonal, out of scope.
- **Regex-based projection filters** — see ADR 001.
