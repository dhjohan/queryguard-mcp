import {
  createRequestStateCodec,
  type RequestStateCodec,
  type ServerContext,
  type ServerOptions,
} from '@modelcontextprotocol/server';
import { readAuthSubject } from '../auth/context.js';
import { logger } from '../observability/logger.js';

/**
 * Multi-round-trip `requestState` (protocol revision 2026-07-28, `PLAN.md`
 * Phase 5). The SDK applies no integrity protection by default; this module
 * wires the SDK's HMAC-SHA256 codec into `ServerOptions.requestState.verify`
 * so echoed state is verified before any handler runs.
 *
 * The payload is SIGNED, NOT ENCRYPTED — non-sensitive fields only (no raw
 * SQL, no PII, no secrets; `HANDOFF.md` 2026-12-25 decision).
 */

/** Payload sealed into the minted `requestState` wire string. */
export interface MrtrApprovalPayload {
  v: 1;
  /** SHA-256 of the exact SQL the approval was minted for. */
  sql_sha256: string;
  /** Enforced row limit the approval was minted with. */
  limit: number;
  /** Mint timestamp (ISO-8601) — informational; expiry is codec-enforced. */
  minted_at: string;
}

/** The codec pair minting/verifying approval state for one deployment. */
export interface MrtrRequestState {
  codec: RequestStateCodec<MrtrApprovalPayload>;
}

/** Environment slice consumed by `createMrtrRequestState`. */
export interface MrtrEnv {
  MRTR_HMAC_SECRET?: string | undefined;
}

/** Guard TTL (~2 minutes, `PLAN.md` Phase 5 item 1). */
const MRTR_STATE_TTL_SECONDS = 120;

/**
 * Runtime shape guard for a decoded payload. The codec verifies the MAC and
 * expiry, but the decoded JSON is still attacker-shaped in the sense that a
 * leaked key or a future mint-site change could seal anything — the handler
 * layer must not trust the payload's fields blindly.
 */
export function isMrtrApprovalPayload(value: unknown): value is MrtrApprovalPayload {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const record = value as {
    v?: unknown;
    sql_sha256?: unknown;
    limit?: unknown;
    minted_at?: unknown;
  };
  return (
    record.v === 1 &&
    typeof record.sql_sha256 === 'string' &&
    typeof record.limit === 'number' &&
    Number.isInteger(record.limit) &&
    record.limit > 0 &&
    typeof record.minted_at === 'string'
  );
}

/**
 * Builds the MRTR state from the environment. Returns `undefined` (MRTR
 * disabled — `NEEDS_CONFIRMATION` keeps its structured refusal) when
 * `MRTR_HMAC_SECRET` is unset or empty; a present-but-malformed secret fails
 * loudly via the codec's `RangeError` (a security variable must never
 * silently degrade).
 */
export function createMrtrRequestState(env: MrtrEnv = process.env): MrtrRequestState | undefined {
  const secret = env.MRTR_HMAC_SECRET;
  if (secret === undefined || secret === '') {
    logger.warn(
      'MRTR_HMAC_SECRET is not set; soft-budget queries are refused instead of eliciting approval',
    );
    return undefined;
  }
  const codec = createRequestStateCodec<MrtrApprovalPayload>({
    key: secret,
    ttlSeconds: MRTR_STATE_TTL_SECONDS,
    // Phase 6a: bind state to the authenticated principal (signed into the
    // MAC) plus the method, so a state minted for alice cannot be echoed by
    // bob. Auth-disabled principals bind to 'anon' uniformly.
    bind: (ctx) => JSON.stringify([readAuthSubject(ctx) ?? 'anon', ctx.mcpReq.method]),
  });
  return { codec };
}

/**
 * `McpServer` options wiring the codec into the verify seam. Explicitly
 * disables the 2025-era legacy shim: this endpoint is modern-only
 * (`legacy: 'reject'`), so an `input_required` return must never be silently
 * fulfilled server-side.
 */
export function mrtrServerOptions(
  mrtr: MrtrRequestState | undefined,
): Pick<ServerOptions, 'requestState' | 'inputRequired'> {
  if (mrtr === undefined) {
    return {};
  }
  return {
    requestState: {
      // Bound wrapper — never rely on method-extraction semantics.
      verify: (state: string, ctx: ServerContext) => mrtr.codec.verify(state, ctx),
    },
    inputRequired: { legacyShim: false },
  };
}
