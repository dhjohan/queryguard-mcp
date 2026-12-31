# ADR 002 — Stateless MRTR: HMAC-signed `requestState`, no session store

- **Status:** accepted (implemented, PR #29, #30, #34) · replay hardening deferred
- **Date:** 2026-12-31
- **Context:** `ARCHITECTURE.md` §5 · `PLAN.md` Phase 5 · spec revision `2026-07-28` (MRTR)

## Context

Budget-soft queries (`NEEDS_CONFIRMATION`) require explicit human approval before
execution (MRTR `input_required`). The approval round-trip must survive any replica in
a stateless fleet; no per-client session store is allowed (invariant in
`ARCHITECTURE.md` §3). The state an operator wants carried across the two round trips is
tiny (which query, which limit, when it was minted, who it was minted for) — not a
session.

## Decision

Use the MCP SDK's `createRequestStateCodec`:

- `requestState` is `v1.<b64url payload>.<b64url mac>` — HMAC-SHA256 over a shared
  operator secret (`MRTR_HMAC_SECRET`, minimum 32 bytes; the codec throws `RangeError`
  on a short secret and startup fails closed).
- Payload (signed, **not** encrypted): `{ v: 1, sql_sha256, limit, minted_at }` — the
  exact-argument SHA-256 (stricter than canonicalized SQL), never SQL text, secrets, or
  PII.
- `bind` = `JSON.stringify([sub, method])` (Phase 6a upgraded method-only → sub+method),
  so a state minted for one principal cannot be replayed by another.
- TTL 120 seconds; constant-time verification; fail-closed codec (any verify error →
  `input_required` round 1 again / structured refusal, never execution).
- Re-validation on retry re-runs the AST firewall and hard cost caps; presented state
  must match this query's fingerprint and enforced limit (`approval_invalid`
  otherwise). Presenting/consuming an approval without the step-up scope
  (`query:approve_expensive`) is a structured `insufficient_scope` refusal.
- Disabled posture (no secret) keeps the Phase 4 structured refusal — fail-safe.

## Consequences

- Verification is key-based, not process-local: mint on replica A, redeem on replica B
  (proven by the two-replica integration test and the `docker compose --profile demo`
  walkthrough).
- Payload is readable by the client (integrity-protected only) — acceptable because it
  carries only fingerprints and limits.
- Replay within the TTL is accepted for the identical query (a read-only `SELECT`
  re-executes identically). Short TTL + `sub`/method binding + identical-fingerprint
  requirement + read-only role bound the risk; a strict single-use nonce store (Redis)
  remains the documented follow-up for strict one-shot semantics.
- All states die with the secret: rotating `MRTR_HMAC_SECRET` invalidates every
  outstanding approval — a feature for incident response.
- `requestState` is NOT AEAD-encrypted; if confidentiality is ever required (it is not
  today), a different codec or AEAD envelope is needed (see §10 out-of-scope in
  `ARCHITECTURE.md`).

## Alternatives considered

- **Server-side approval store (Redis)** — adds a stateful dependency and an
  availability coupling for a 120-second payload; rejected for v1 (revisit with the
  nonce store).
- **Encrypted (`AEAD`) state** — hides only fingerprints; gains nothing over signing
  and loses nothing either; deferred.
- **Method-only bind** — allowed cross-user replay of an approval; rejected at Phase 6a.
- **Canonicalized SQL hash** — ambiguous normalization semantics; exact-argument
  SHA-256 chosen instead.
