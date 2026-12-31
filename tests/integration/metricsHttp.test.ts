import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Catalog } from '../../src/db/catalog.js';
import { createCatalog } from '../../src/db/catalog.js';
import { createDbPool } from '../../src/db/pool.js';
import { createHttpApp, type HttpApp, type HttpAppOptions } from '../../src/http.js';
import { createMetrics } from '../../src/observability/metrics.js';
import { createPiiRuleResolver, loadPolicy } from '../../src/policy/schema.js';
import { rpc } from '../helpers/mcpRpc.js';

/**
 * Phase 6c integration suite: the token-gated `GET /metrics` endpoint.
 * Disabled by default (404), requires `Authorization: Bearer <metricsToken>`
 * when configured, serves the Prometheus text exposition, and reflects the
 * counters incremented by real MCP tool calls (fresh registry per app, so
 * counts are exact). The route is never rate limited and needs no database.
 */

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';
const METRICS_TOKEN = 'metrics-test-token-0123456789abcdef';

async function startApp(options: HttpAppOptions): Promise<{ app: HttpApp; baseUrl: string }> {
  const app = createHttpApp(options);
  await new Promise<void>((resolve) => app.server.listen(0, resolve));
  const { port } = app.server.address() as AddressInfo;
  return { app, baseUrl: `http://127.0.0.1:${port}` };
}

async function stopApp(app: HttpApp): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    app.server.close((error?: Error) => (error ? reject(error) : resolve()));
  });
  await app.close();
}

describe('Phase 6c - /metrics endpoint (integration)', () => {
  it('answers 404 when neither a registry nor a token is configured', async () => {
    const { app, baseUrl } = await startApp({ rateLimiter: false });
    try {
      const res = await fetch(`${baseUrl}/metrics`);
      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({ error: 'not_found' });
    } finally {
      await stopApp(app);
    }
  });

  it('answers 404 when a registry is configured but the token is unset', async () => {
    const { app, baseUrl } = await startApp({
      rateLimiter: false,
      metrics: createMetrics(),
    });
    try {
      const res = await fetch(`${baseUrl}/metrics`);
      expect(res.status).toBe(404);
    } finally {
      await stopApp(app);
    }
  });

  it('answers 404 when a token is configured but no registry is injected', async () => {
    const { app, baseUrl } = await startApp({
      rateLimiter: false,
      metricsToken: METRICS_TOKEN,
    });
    try {
      const res = await fetch(`${baseUrl}/metrics`, {
        headers: { authorization: `Bearer ${METRICS_TOKEN}` },
      });
      expect(res.status).toBe(404);
    } finally {
      await stopApp(app);
    }
  });

  it('requires the bearer token and serves the text exposition', async () => {
    const { app, baseUrl } = await startApp({
      rateLimiter: false,
      metrics: createMetrics(),
      metricsToken: METRICS_TOKEN,
    });
    try {
      const unauthenticated = await fetch(`${baseUrl}/metrics`);
      expect(unauthenticated.status).toBe(401);
      expect(unauthenticated.headers.get('www-authenticate')).toContain('Bearer');

      const wrongToken = await fetch(`${baseUrl}/metrics`, {
        headers: { authorization: 'Bearer wrong-token' },
      });
      expect(wrongToken.status).toBe(401);

      // Bare scheme with no credential is not a valid bearer header.
      const bareScheme = await fetch(`${baseUrl}/metrics`, {
        headers: { authorization: 'Bearer' },
      });
      expect(bareScheme.status).toBe(401);

      // Scheme must be exactly "bearer" (case-insensitive), followed by whitespace.
      const gluedScheme = await fetch(`${baseUrl}/metrics`, {
        headers: { authorization: `bearerx ${METRICS_TOKEN}` },
      });
      expect(gluedScheme.status).toBe(401);

      // Scheme match is case-insensitive.
      const lowercaseScheme = await fetch(`${baseUrl}/metrics`, {
        headers: { authorization: `bearer ${METRICS_TOKEN}` },
      });
      expect(lowercaseScheme.status).toBe(200);

      const res = await fetch(`${baseUrl}/metrics`, {
        headers: { authorization: `Bearer ${METRICS_TOKEN}` },
      });
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toContain('text/plain');
      expect(res.headers.get('cache-control')).toBe('no-store');
      const body = await res.text();
      expect(body).toContain('# TYPE queryguard_requests_total counter');
      expect(body).toContain('# TYPE queryguard_explain_cost histogram');
      expect(body).toContain('queryguard_explain_cost_count 0');

      const head = await fetch(`${baseUrl}/metrics`, {
        method: 'HEAD',
        headers: { authorization: `Bearer ${METRICS_TOKEN}` },
      });
      expect(head.status).toBe(200);
      expect(await head.text()).toBe('');

      const posted = await fetch(`${baseUrl}/metrics`, {
        method: 'POST',
        headers: { authorization: `Bearer ${METRICS_TOKEN}` },
      });
      expect(posted.status).toBe(405);
    } finally {
      await stopApp(app);
    }
  });

  it('reflects counters incremented by real MCP tool calls', async () => {
    const pool = createDbPool(connectionString);
    try {
      await pool.query('SELECT 1');
    } catch (error) {
      await pool.end();
      throw new Error(
        'cannot reach the sandbox Postgres; start it with `docker compose up -d --wait`',
        { cause: error },
      );
    }
    const policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));
    const catalog: Catalog = createCatalog(pool, {
      resolvePiiRule: createPiiRuleResolver(policy),
    });
    const registry = createMetrics();
    const { app, baseUrl } = await startApp({
      rateLimiter: false,
      metrics: registry,
      metricsToken: METRICS_TOKEN,
      serverDeps: { pool, policy, catalog, metrics: registry },
    });
    try {
      const { status } = await rpc(baseUrl, 'tools/call', {
        name: 'explain_query',
        arguments: { sql: 'SELECT 1' },
      });
      expect(status).toBe(200);

      const res = await fetch(`${baseUrl}/metrics`, {
        headers: { authorization: `Bearer ${METRICS_TOKEN}` },
      });
      expect(res.status).toBe(200);
      const body = await res.text();
      expect(body).toContain('queryguard_requests_total{tool="explain_query",verdict="ok"} 1');
      expect(body).toContain('queryguard_explain_cost_count 1');
    } finally {
      await stopApp(app);
      await pool.end();
    }
  });

  it('is never rate limited (35 unauthenticated-bucket requests all pass)', async () => {
    const { app, baseUrl } = await startApp({
      // Deliberately the DEFAULT limiter: its 'other' bucket holds 30 tokens.
      metrics: createMetrics(),
      metricsToken: METRICS_TOKEN,
    });
    try {
      for (let i = 0; i < 35; i += 1) {
        const res = await fetch(`${baseUrl}/metrics`, {
          headers: { authorization: `Bearer ${METRICS_TOKEN}` },
        });
        expect(res.status).toBe(200);
      }
    } finally {
      await stopApp(app);
    }
  });
});
