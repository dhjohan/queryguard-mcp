import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Catalog } from '../../src/db/catalog.js';
import { createHttpApp, type HttpApp } from '../../src/http.js';
import { loadPolicy } from '../../src/policy/schema.js';
import { MODERN_VERSION, rpc } from '../helpers/mcpRpc.js';

/**
 * Phase 4b unit suite: the MCP surface (discovery metadata, cacheable
 * resources, tool registration) against a fake catalog and a mock pool that
 * must never be touched. Deep protocol conformance and DB-backed execution
 * live in `tests/integration/mcpHttp.test.ts`.
 */

const policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));

function emptyCatalog(): Catalog {
  return {
    getSnapshot: async () => ({ loadedAt: new Date(), columns: new Map(), tables: new Map() }),
    refresh: async () => {
      throw new Error('not used');
    },
    getTable: async () => undefined,
    getColumn: async () => undefined,
  };
}

/** A pool whose every use fails loudly; no unit test here may reach the DB. */
function forbiddenPool(): Pool {
  return {
    connect: async () => {
      throw new Error('unit tests must not touch the database');
    },
  } as unknown as Pool;
}

describe('MCP server surface (unit)', () => {
  let app: HttpApp;
  let baseUrl: string;

  beforeAll(async () => {
    app = createHttpApp({
      rateLimiter: false,
      serverDeps: { pool: forbiddenPool(), policy, catalog: emptyCatalog() },
    });
    await new Promise<void>((resolve) => app.server.listen(0, resolve));
    const address = app.server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      app.server.close((error?: Error) => (error ? reject(error) : resolve()));
    });
    await app.close();
  });

  it('answers server/discover with instructions, versions, and cache hints', async () => {
    const { status, body } = await rpc(baseUrl, 'server/discover');
    expect(status).toBe(200);
    expect(body.result?.resultType).toBe('complete');
    expect(body.result?.instructions).toContain('AST firewall');
    expect(body.result?.supportedVersions).toContain(MODERN_VERSION);
    expect(body.result?.ttlMs).toBe(60000);
    expect(body.result?.cacheScope).toBe('public');
  });

  it('lists the three tools in deterministic order with cache hints', async () => {
    const { status, body } = await rpc(baseUrl, 'tools/list');
    expect(status).toBe(200);
    const tools = body.result?.tools as Array<{ name: string }> | undefined;
    expect(tools?.map((tool) => tool.name)).toEqual([
      'inspect_table',
      'explain_query',
      'execute_query',
    ]);
    expect(body.result?.ttlMs).toBe(60000);
    expect(body.result?.cacheScope).toBe('public');
  });

  it('lists the two static resources (templates are listed separately)', async () => {
    const { status, body } = await rpc(baseUrl, 'resources/list');
    expect(status).toBe(200);
    const resources = body.result?.resources as Array<{ uri: string }> | undefined;
    const uris = resources?.map((resource) => resource.uri) ?? [];
    expect(uris).toContain('schema://catalog');
    expect(uris).toContain('policy://summary');
    expect(uris.some((uri) => uri.startsWith('schema://tables/'))).toBe(false);
    expect(body.result?.ttlMs).toBe(60000);
    expect(body.result?.cacheScope).toBe('public');
  });

  it('reads policy://summary as JSON matching db/policy.yaml', async () => {
    const { status, body } = await rpc(baseUrl, 'resources/read', { uri: 'policy://summary' });
    expect(status).toBe(200);
    const contents = body.result?.contents as Array<{ text: string }> | undefined;
    const parsed = JSON.parse(contents?.[0]?.text ?? '{}') as {
      version: number;
      allowedSchemas: string[];
    };
    expect(parsed.version).toBe(1);
    expect(parsed.allowedSchemas).toEqual(['public']);
    expect(body.result?.ttlMs).toBe(60000);
    expect(body.result?.cacheScope).toBe('public');
  });

  it('returns -32602 for an unknown table resource', async () => {
    const { body } = await rpc(baseUrl, 'resources/read', {
      uri: 'schema://tables/nonexistent',
    });
    expect(body.error?.code).toBe(-32602);
  });

  it('inspect_table rejects a non-allowed schema and a missing table', async () => {
    const denied = await rpc(baseUrl, 'tools/call', {
      name: 'inspect_table',
      arguments: { table: 'pg_catalog.pg_class' },
    });
    expect(denied.status).toBe(200);
    const deniedResult = denied.body.result as
      | { isError?: boolean; content?: Array<{ text: string }> }
      | undefined;
    expect(deniedResult?.isError).toBe(true);
    expect(deniedResult?.content?.[0]?.text).toContain('invalid_table');

    const missing = await rpc(baseUrl, 'tools/call', {
      name: 'inspect_table',
      arguments: { table: 'no_such_table' },
    });
    const missingResult = missing.body.result as
      | { isError?: boolean; content?: Array<{ text: string }> }
      | undefined;
    expect(missingResult?.isError).toBe(true);
    expect(missingResult?.content?.[0]?.text).toContain('table_not_found');
  });
});
