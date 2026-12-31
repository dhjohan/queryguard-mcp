import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Catalog } from '../../src/db/catalog.js';
import { createCatalog } from '../../src/db/catalog.js';
import { checkPoolHealth, createDbPool } from '../../src/db/pool.js';
import { createHttpApp, type HttpApp } from '../../src/http.js';
import { createPiiRuleResolver, loadPolicy } from '../../src/policy/schema.js';
import { rpc } from '../helpers/mcpRpc.js';

/**
 * Phase 6b integration suite: the default token-bucket limiter, wired after
 * auth and before the MCP handler, against the live sandbox Postgres. The
 * fresh app instance in this file owns its buckets; the default
 * `execute_query` rule is 10 tokens with a 1-token/second refill, so the
 * eleventh call in a burst is refused with 429 + `Retry-After`. Other tool
 * keys, probes, and the discovery document keep their own budgets.
 */

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

interface ToolCallResult {
  resultType?: string;
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
}

describe('Phase 6b - rate limiting over HTTP (integration)', () => {
  let app: HttpApp;
  let baseUrl: string;
  let pool: ReturnType<typeof createDbPool>;

  beforeAll(async () => {
    pool = createDbPool(connectionString);
    try {
      await pool.query('SELECT 1');
    } catch (error) {
      throw new Error(
        'cannot reach the sandbox Postgres; start it with `docker compose up -d --wait`',
        { cause: error },
      );
    }
    const policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));
    const catalog: Catalog = createCatalog(pool, {
      resolvePiiRule: createPiiRuleResolver(policy),
    });
    // Deliberately NO rateLimiter option: this file exercises the defaults.
    app = createHttpApp({
      readinessCheck: () => checkPoolHealth(pool),
      serverDeps: { pool, policy, catalog },
    });
    await new Promise<void>((resolve) => app.server.listen(0, resolve));
    baseUrl = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      app.server.close((error?: Error) => (error ? reject(error) : resolve()));
    });
    await app.close();
    await pool.end();
  });

  it('serves the first burst of execute_query calls, then 429 with Retry-After', async () => {
    let lastStatus = 0;
    for (let i = 0; i < 10; i += 1) {
      const { status, body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: { sql: 'SELECT 1' },
      });
      lastStatus = status;
      expect(status).toBe(200);
      const result = body.result as ToolCallResult | undefined;
      expect(result?.resultType).toBe('complete');
    }
    const refused = await rpc(baseUrl, 'tools/call', {
      name: 'execute_query',
      arguments: { sql: 'SELECT 1' },
    });
    expect(lastStatus).toBe(200);
    expect(refused.status).toBe(429);
    expect(refused.headers.get('retry-after')).toBeTruthy();
    const body = refused.body as unknown as { error?: string; retry_after?: number };
    expect(body.error).toBe('rate_limited');
    expect(body.retry_after).toBeGreaterThanOrEqual(1);
  });

  it('keeps other tool keys, resources, probes and discovery unaffected by the exhausted bucket', async () => {
    const catalog = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    // Discovery is served only when auth is enabled; with auth disabled this
    // path falls through to the MCP handler (400) - either way it is NOT 429.
    expect(catalog.status).not.toBe(429);
    const health = await fetch(`${baseUrl}/healthz`);
    expect(health.status).toBe(200);
    const { status } = await rpc(baseUrl, 'resources/read', { uri: 'policy://summary' });
    expect(status).toBe(200);
  });
});
