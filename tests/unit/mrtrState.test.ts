import { createRequestStateCodec, type ServerContext } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createMrtrRequestState,
  type MrtrApprovalPayload,
  mrtrServerOptions,
} from '../../src/mcp/requestState.js';
import { logger } from '../../src/observability/logger.js';

/**
 * Phase 5a unit suite: the MRTR request-state wiring around the SDK codec -
 * mint/verify round-trip, tamper/expiry/bind-mismatch rejection, key
 * length enforcement, environment semantics, and the `McpServer` options
 * spread. Phase 6a extends the bind to the authenticated principal
 * (`[sub, method]`), tested here per principal. The codec itself is SDK
 * code; these tests pin the contract the pipeline and the HTTP surface
 * rely on.
 */

const KEY = 'k'.repeat(48);

const PAYLOAD: MrtrApprovalPayload = {
  v: 1,
  sql_sha256: 'a'.repeat(64),
  limit: 500,
  minted_at: new Date('2026-12-30T00:00:00.000Z').toISOString(),
};

/**
 * Minimal `ServerContext` stub. The bind hook reads `mcpReq.method` and
 * (Phase 6a) the authenticated principal from `http.authInfo.extra.sub`.
 */
function ctx(method: string, principal?: string): ServerContext {
  if (principal === undefined) {
    return { mcpReq: { method } } as unknown as ServerContext;
  }
  return {
    mcpReq: { method },
    http: { authInfo: { extra: { sub: principal } } },
  } as unknown as ServerContext;
}

function codec(ttlSeconds = 120) {
  return createRequestStateCodec<MrtrApprovalPayload>({
    key: KEY,
    ttlSeconds,
    bind: (context) => context.mcpReq.method,
  });
}

describe('Phase 5a — MRTR request-state codec wiring', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('createRequestStateCodec contract (pinned for the pipeline)', () => {
    it('round-trips a minted payload through verify', async () => {
      const state = await codec().mint(PAYLOAD, ctx('tools/call'));
      expect(typeof state).toBe('string');
      expect(state.startsWith('v1.')).toBe(true);
      await expect(codec().verify(state, ctx('tools/call'))).resolves.toEqual(PAYLOAD);
    });

    it('rejects a tampered wire string with the fixed reason mac', async () => {
      const state = await codec().mint(PAYLOAD, ctx('tools/call'));
      const tampered = state.slice(0, -2) + (state.endsWith('AA') ? 'BB' : 'AA');
      expect(tampered).not.toBe(state);
      await expect(codec().verify(tampered, ctx('tools/call'))).rejects.toThrow(/^mac$/);
    });

    it('rejects an expired state with the fixed reason expired', async () => {
      const state = await codec(1).mint(PAYLOAD, ctx('tools/call'));
      // The codec stores exp = floor(now)+ttl and rejects only when
      // floor(now) > exp, so a TTL-1 state can take just under 2s to expire
      // (mint at T.001 -> expired from T+2). 2100ms is deterministic.
      await new Promise((resolve) => setTimeout(resolve, 2100));
      await expect(codec(1).verify(state, ctx('tools/call'))).rejects.toThrow(/^expired$/);
    });

    it('rejects a state echoed under a different bind with the fixed reason bind', async () => {
      const state = await codec().mint(PAYLOAD, ctx('tools/call'));
      await expect(codec().verify(state, ctx('resources/read'))).rejects.toThrow(/^bind$/);
    });

    it('refuses a key shorter than 32 bytes at construction (RangeError)', () => {
      expect(() => createRequestStateCodec({ key: 'short' })).toThrow(RangeError);
    });
  });

  describe('createMrtrRequestState environment semantics', () => {
    it('disables MRTR (undefined + one warning) when the secret is unset or empty', () => {
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      expect(createMrtrRequestState({})).toBeUndefined();
      expect(createMrtrRequestState({ MRTR_HMAC_SECRET: '' })).toBeUndefined();
      expect(warn).toHaveBeenCalledTimes(2);
      expect(warn.mock.calls[0]?.[0]).toContain('MRTR_HMAC_SECRET');
    });

    it('builds a codec from a present secret that round-trips the payload', async () => {
      const mrtr = createMrtrRequestState({ MRTR_HMAC_SECRET: KEY });
      if (mrtr === undefined) {
        throw new Error('narrowing guard');
      }
      const state = await mrtr.codec.mint(PAYLOAD, ctx('tools/call'));
      await expect(mrtr.codec.verify(state, ctx('tools/call'))).resolves.toEqual(PAYLOAD);
    });

    it('binds the state to the authenticated principal (alice cannot replay as bob)', async () => {
      const mrtr = createMrtrRequestState({ MRTR_HMAC_SECRET: KEY });
      if (mrtr === undefined) {
        throw new Error('narrowing guard');
      }
      const state = await mrtr.codec.mint(PAYLOAD, ctx('tools/call', 'alice'));
      await expect(mrtr.codec.verify(state, ctx('tools/call', 'alice'))).resolves.toEqual(PAYLOAD);
      // alice -> bob bind mismatch: a state minted for alice is refused for bob.
      await expect(mrtr.codec.verify(state, ctx('tools/call', 'bob'))).rejects.toThrow(/^bind$/);
      // Same principal, different method: also refused.
      await expect(mrtr.codec.verify(state, ctx('resources/read', 'alice'))).rejects.toThrow(
        /^bind$/,
      );
    });

    it('binds anonymous principals (auth disabled) to a stable anon bind', async () => {
      const mrtr = createMrtrRequestState({ MRTR_HMAC_SECRET: KEY });
      if (mrtr === undefined) {
        throw new Error('narrowing guard');
      }
      const state = await mrtr.codec.mint(PAYLOAD, ctx('tools/call'));
      await expect(mrtr.codec.verify(state, ctx('tools/call'))).resolves.toEqual(PAYLOAD);
    });

    it('fails loudly on a present-but-malformed secret (RangeError)', () => {
      expect(() => createMrtrRequestState({ MRTR_HMAC_SECRET: 'short' })).toThrow(RangeError);
    });
  });

  describe('mrtrServerOptions', () => {
    it('returns {} when MRTR is disabled', () => {
      expect(mrtrServerOptions(undefined)).toEqual({});
    });

    it('wires the verify hook and disables the 2025-era legacy shim', async () => {
      const mrtr = createMrtrRequestState({ MRTR_HMAC_SECRET: KEY });
      if (mrtr === undefined) {
        throw new Error('narrowing guard');
      }
      const options = mrtrServerOptions(mrtr);
      expect(options.inputRequired).toEqual({ legacyShim: false });
      const verify = options.requestState?.verify;
      expect(typeof verify).toBe('function');

      const state = await mrtr.codec.mint(PAYLOAD, ctx('tools/call'));
      expect(await verify?.(state, ctx('tools/call'))).toEqual(PAYLOAD);
      // The hook delegates to the codec, so the principal+method bind still applies.
      await expect(verify?.(state, ctx('resources/read'))).rejects.toThrow(/^bind$/);
    });
  });
});
