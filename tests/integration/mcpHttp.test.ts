import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { McpServer, MissingRequiredClientCapabilityError } from '@modelcontextprotocol/server';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Catalog } from '../../src/db/catalog.js';
import { createCatalog } from '../../src/db/catalog.js';
import { checkPoolHealth, createDbPool } from '../../src/db/pool.js';
import { createHttpApp, type HttpApp } from '../../src/http.js';
import { createPiiRuleResolver, loadPolicy, type Policy } from '../../src/policy/schema.js';
import { MODERN_VERSION, rpc } from '../helpers/mcpRpc.js';

/**
 * Phase 4b integration suite: the full MCP surface over HTTP against the
 * live sandbox Postgres — discovery, cacheable resources, all three tools
 * end to end (AST firewall, EXPLAIN budgets, cursor execution, OID masking),
 * the protocol error ladder (-32020/-32021/-32022), legacy rejection, and
 * stateless concurrency.
 *
 * Every expectation here was verified against the sandbox seed (10k users,
 * 250k orders, 50k audit_events without an event_type index) — see the
 * Phase 4 plan's Appendix A.
 */

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

/** Shapes a tools/call result for assertions. */
interface ToolCallResult {
  resultType?: string;
  isError?: boolean;
  content?: Array<{ text: string }>;
  structuredContent?: Record<string, unknown>;
}

function toolPayload(result: ToolCallResult | undefined): Record<string, unknown> {
  return JSON.parse(result?.content?.[0]?.text ?? '{}') as Record<string, unknown>;
}

describe('MCP over HTTP (integration)', () => {
  let app: HttpApp;
  let baseUrl: string;
  let pool: ReturnType<typeof createDbPool>;
  let inspector: ReturnType<typeof createDbPool>;
  let catalog: Catalog;
  let policy: Policy;

  beforeAll(async () => {
    pool = createDbPool(connectionString);
    inspector = createDbPool(connectionString);
    try {
      await pool.query('SELECT 1');
    } catch (error) {
      throw new Error(
        'cannot reach the sandbox Postgres; start it with `docker compose up -d --wait`',
        { cause: error },
      );
    }
    policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));
    catalog = createCatalog(pool, { resolvePiiRule: createPiiRuleResolver(policy) });
    app = createHttpApp({
      readinessCheck: () => checkPoolHealth(pool),
      serverDeps: { pool, policy, catalog },
      rateLimiter: false,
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
    await pool.end();
    await inspector.end();
  });

  it('reports ready against Postgres', async () => {
    const response = await fetch(`${baseUrl}/readyz`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: 'ready' });
  });

  it('answers server/discover with versions and cache hints', async () => {
    const { status, body } = await rpc(baseUrl, 'server/discover');
    expect(status).toBe(200);
    expect(body.result?.resultType).toBe('complete');
    expect(body.result?.instructions).toBeTruthy();
    expect(body.result?.supportedVersions).toContain(MODERN_VERSION);
    expect(body.result?.ttlMs).toBe(60000);
    expect(body.result?.cacheScope).toBe('public');
  });

  describe('resources', () => {
    it('schema://catalog lists the seeded tables and no system schemas', async () => {
      const { status, body } = await rpc(baseUrl, 'resources/read', { uri: 'schema://catalog' });
      expect(status).toBe(200);
      const contents = body.result?.contents as Array<{ text: string }> | undefined;
      const parsed = JSON.parse(contents?.[0]?.text ?? '{}') as {
        tables: Array<{ schema: string; table: string }>;
      };
      const names = parsed.tables.map((table) => `${table.schema}.${table.table}`).sort();
      expect(names).toEqual([
        'public.api_keys',
        'public.audit_events',
        'public.order_items',
        'public.orders',
        'public.payments',
        'public.tenants',
        'public.users',
      ]);
    });

    it('schema://tables/users marks PII columns unfilterable', async () => {
      const { status, body } = await rpc(baseUrl, 'resources/read', {
        uri: 'schema://tables/users',
      });
      expect(status).toBe(200);
      const contents = body.result?.contents as Array<{ text: string }> | undefined;
      const parsed = JSON.parse(contents?.[0]?.text ?? '{}') as {
        columns: Array<{ name: string; filterable: boolean; piiStrategy: string | null }>;
      };
      const byName = new Map(parsed.columns.map((column) => [column.name, column]));
      for (const name of ['email', 'phone', 'full_name', 'password_hash', 'ssn_encrypted']) {
        expect(byName.get(name)?.filterable, `${name} must be unfilterable`).toBe(false);
      }
      expect(byName.get('id')?.filterable).toBe(true);
      expect(byName.get('status')?.filterable).toBe(true);
      expect(byName.get('email')?.piiStrategy).toBe('mask_email');
      expect(byName.get('password_hash')?.piiStrategy).toBe('hard_deny');
    });

    it('returns -32602 for an unknown table resource', async () => {
      const { body } = await rpc(baseUrl, 'resources/read', {
        uri: 'schema://tables/does_not_exist',
      });
      expect(body.error?.code).toBe(-32602);
    });

    it('policy://summary returns the active policy with cache hints', async () => {
      const { status, body } = await rpc(baseUrl, 'resources/read', { uri: 'policy://summary' });
      expect(status).toBe(200);
      const contents = body.result?.contents as Array<{ text: string }> | undefined;
      const parsed = JSON.parse(contents?.[0]?.text ?? '{}') as { version: number };
      expect(parsed.version).toBe(1);
      expect(body.result?.ttlMs).toBe(60000);
      expect(body.result?.cacheScope).toBe('public');
    });
  });

  describe('inspect_table', () => {
    it('returns users column metadata', async () => {
      const { status, body } = await rpc(baseUrl, 'tools/call', {
        name: 'inspect_table',
        arguments: { table: 'users' },
      });
      expect(status).toBe(200);
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBeUndefined();
      const columns = result?.structuredContent?.columns as unknown[] | undefined;
      expect((columns ?? []).length).toBeGreaterThan(0);
    });

    it('rejects pg_catalog.pg_class as an invalid table reference', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'inspect_table',
        arguments: { table: 'pg_catalog.pg_class' },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBe(true);
      expect(toolPayload(result).error).toBe('invalid_table');
    });
  });

  describe('explain_query', () => {
    it('reports DENY for a full scan of orders', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'explain_query',
        arguments: { sql: 'SELECT * FROM orders' },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBeUndefined();
      const explain = result?.structuredContent?.explain as { verdict: string } | undefined;
      expect(explain?.verdict).toBe('DENY');
    });

    it('reports ALLOW with an index hint for the audit_events filter', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'explain_query',
        arguments: { sql: "SELECT * FROM audit_events WHERE event_type = 'login'" },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBeUndefined();
      const explain = result?.structuredContent?.explain as
        | { verdict: string; hints: Array<Record<string, unknown>> }
        | undefined;
      expect(explain?.verdict).toBe('ALLOW');
      expect(explain?.hints).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            schema: 'public',
            table: 'audit_events',
            column: 'event_type',
          }),
        ]),
      );
    });

    it('rejects a top-level EXPLAIN statement', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'explain_query',
        arguments: { sql: 'EXPLAIN SELECT id FROM users' },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBe(true);
      expect(toolPayload(result).status).toBe('ast_denied');
    });
  });

  describe('execute_query', () => {
    it('masks PII through aliases and reports maskedColumns', async () => {
      const { status, body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: {
          sql: 'SELECT id, email AS contact, phone, full_name FROM users WHERE id = 1',
        },
      });
      expect(status).toBe(200);
      const result = body.result as ToolCallResult | undefined;
      expect(result?.resultType).toBe('complete');
      expect(result?.isError).toBeUndefined();
      const rows = result?.structuredContent?.rows as Array<Record<string, unknown>> | undefined;
      const row = rows?.[0];
      expect(row?.contact).toBe('u***@example.com');
      expect(row?.phone).toBe('***-***-0001');
      expect(row?.full_name).toBe('U 1');
      expect(result?.structuredContent?.maskedColumns).toEqual(
        expect.arrayContaining([
          'public.users.email',
          'public.users.phone',
          'public.users.full_name',
        ]),
      );
    });

    it('binds parameters across EXPLAIN and cursor execution', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: {
          sql: 'SELECT id, status FROM orders WHERE tenant_id = $1 LIMIT 5',
          params: [1],
        },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBeUndefined();
      expect(result?.structuredContent?.rowCount).toBe(5);
      const rows = result?.structuredContent?.rows as unknown[] | undefined;
      expect(rows).toHaveLength(5);
    });

    it('caps at default_row_limit with row_cap truncation', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: { sql: 'SELECT id, status FROM users' },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.structuredContent?.rowCount).toBe(500);
      expect(result?.structuredContent?.truncated).toBe(true);
      expect(result?.structuredContent?.truncationReason).toBe('row_cap');
    });

    it('denies DELETE at the AST layer', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: { sql: 'DELETE FROM users' },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBe(true);
      expect(toolPayload(result).status).toBe('ast_denied');
    });

    it('denies a full scan of orders by cost budget', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: { sql: 'SELECT * FROM orders' },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBe(true);
      expect(toolPayload(result).status).toBe('budget_denied');
    });

    it('never returns a hard-secret value', async () => {
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: { sql: 'SELECT password_hash FROM users LIMIT 1' },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBe(true);
      const payload = toolPayload(result);
      expect(payload.status).toBe('error');
      expect(payload.message).toBe('permission denied by database role policy');
      const text = result?.content?.[0]?.text ?? '';
      expect(text).not.toContain('argon2id');
    });

    it('refuses a soft-zone query with needs_confirmation (strict-policy instance)', async () => {
      // audit_events 'login' plans at cost ~1414: under the default
      // soft_total_cost (5000) it is ALLOW, but over a strict 50 it lands
      // in the soft zone. (audit_events has no `status` column — do not
      // select one.)
      const strictPolicy: Policy = {
        ...policy,
        budgets: { ...policy.budgets, soft_total_cost: 50 },
      };
      const strictApp = createHttpApp({
        serverDeps: { pool, policy: strictPolicy, catalog },
        rateLimiter: false,
      });
      await new Promise<void>((resolve) => strictApp.server.listen(0, resolve));
      const strictUrl = `http://127.0.0.1:${(strictApp.server.address() as AddressInfo).port}`;
      try {
        const { body } = await rpc(strictUrl, 'tools/call', {
          name: 'execute_query',
          arguments: { sql: "SELECT * FROM audit_events WHERE event_type = 'login'" },
        });
        const result = body.result as ToolCallResult | undefined;
        expect(result?.isError).toBe(true);
        expect(toolPayload(result).status).toBe('needs_confirmation');
      } finally {
        await new Promise<void>((resolve, reject) => {
          strictApp.server.close((error?: Error) => (error ? reject(error) : resolve()));
        });
        await strictApp.close();
      }
    });

    it('cleans up after a post-DECLARE runtime error (no leaked cursor or transaction)', async () => {
      // Plans cleanly (no constant folding), DECLAREs, then fails at FETCH
      // with 22P02; the aborted-transaction CLOSE failure (25P02) is
      // tolerated and ROLLBACK still recovers the connection.
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: { sql: "SELECT (id::text || '_x')::int AS boom FROM users LIMIT 5" },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBe(true);
      const payload = toolPayload(result);
      expect(payload.status).toBe('error');
      expect(payload.code).toBe('22P02');
      expect(payload.message).toBe('database error (22P02) during execution');

      // Cross-session leak signals: pg_cursors is session-scoped (a sanity
      // check here), but an idle-in-transaction backend would prove a
      // leaked open transaction. Both must be zero after the failed call.
      const cursors = await inspector.query<{ open: number }>(
        'SELECT count(*)::int AS open FROM pg_cursors',
      );
      expect(cursors.rows[0]?.open).toBe(0);
      const idle = await inspector.query<{ idle: number }>(
        "SELECT count(*)::int AS idle FROM pg_stat_activity WHERE state = 'idle in transaction'",
      );
      expect(idle.rows[0]?.idle).toBe(0);

      // The failed call's connection was released cleanly: a follow-up
      // query on the same app instance succeeds.
      const followUp = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: { sql: 'SELECT id FROM users LIMIT 1' },
      });
      const followResult = followUp.body.result as ToolCallResult | undefined;
      expect(followResult?.isError).toBeUndefined();
      expect(followResult?.structuredContent?.rowCount).toBe(1);
    });

    it('disambiguates duplicate column names end to end', async () => {
      // The WHERE u.id = 1 filter matters: the unfiltered join plans a Seq
      // Scan over 250k orders rows (budget_denied); filtered, it uses index
      // nested loops (ALLOW). Postgres returns two fields both named "id".
      const { body } = await rpc(baseUrl, 'tools/call', {
        name: 'execute_query',
        arguments: {
          sql: 'SELECT u.id, o.id FROM users u JOIN orders o ON o.user_id = u.id WHERE u.id = 1 LIMIT 1',
        },
      });
      const result = body.result as ToolCallResult | undefined;
      expect(result?.isError).toBeUndefined();
      expect(result?.structuredContent?.columns).toEqual(['id', 'id_2']);
      const rows = result?.structuredContent?.rows as unknown[] | undefined;
      expect(rows).toHaveLength(1);
    });
  });

  describe('protocol error ladder', () => {
    it('answers -32020 when the Mcp-Name header disagrees with the tool body', async () => {
      const { status, body } = await rpc(
        baseUrl,
        'tools/call',
        { name: 'execute_query', arguments: { sql: 'SELECT 1' } },
        { toolName: 'inspect_table' },
      );
      expect(status).toBe(400);
      expect(body.error?.code).toBe(-32020);
    });

    it('answers -32020 when the protocol-version header disagrees with the envelope', async () => {
      const { status, body } = await rpc(
        baseUrl,
        'server/discover',
        {},
        {
          headers: { 'MCP-Protocol-Version': '2025-11-25' },
        },
      );
      expect(status).toBe(400);
      expect(body.error?.code).toBe(-32020);
    });

    it('answers -32020 when the Mcp-Name header disagrees with the resource uri', async () => {
      const { status, body } = await rpc(
        baseUrl,
        'resources/read',
        { uri: 'policy://summary' },
        { resourceUri: 'schema://catalog' },
      );
      expect(status).toBe(400);
      expect(body.error?.code).toBe(-32020);
    });

    it('answers -32021 when a tool requires an undeclared client capability', async () => {
      const strictApp = createHttpApp({
        rateLimiter: false,
        mcpServerFactory: (): McpServer => {
          const server = new McpServer({ name: 'capability-probe', version: '0.0.0' });
          server.registerTool(
            'needs_elicitation',
            {
              title: 'Needs Elicitation',
              description: 'Test-only tool that requires the elicitation capability.',
            },
            async () => {
              throw new MissingRequiredClientCapabilityError({
                requiredCapabilities: { elicitation: {} },
              });
            },
          );
          return server;
        },
      });
      await new Promise<void>((resolve) => strictApp.server.listen(0, resolve));
      const strictUrl = `http://127.0.0.1:${(strictApp.server.address() as AddressInfo).port}`;
      try {
        const { status, body } = await rpc(strictUrl, 'tools/call', {
          name: 'needs_elicitation',
          arguments: {},
        });
        expect(status).toBe(400);
        expect(body.error?.code).toBe(-32021);
        expect(body.error?.data).toHaveProperty('requiredCapabilities');
      } finally {
        await new Promise<void>((resolve, reject) => {
          strictApp.server.close((error?: Error) => (error ? reject(error) : resolve()));
        });
        await strictApp.close();
      }
    });

    it('answers -32022 for an unsupported protocol version claim', async () => {
      const { status, body } = await rpc(
        baseUrl,
        'server/discover',
        {},
        {
          protocolVersion: '2099-01-01',
        },
      );
      expect(status).toBe(400);
      expect(body.error?.code).toBe(-32022);
    });

    it('rejects legacy 2025-era initialize traffic', async () => {
      const response = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-11-25',
            capabilities: {},
            clientInfo: { name: 'legacy-probe', version: '0.0.0' },
          },
        }),
      });
      expect(response.status).toBe(400);
      const body = (await response.json()) as { error?: { code: number } };
      expect(body.error?.code).toBeTypeOf('number');
    });
  });

  it('serves parallel stateless requests without session headers', async () => {
    const calls: Array<{ sql: string; params?: number[] }> = [
      { sql: 'SELECT id FROM users LIMIT 1' },
      { sql: 'DELETE FROM users' },
      { sql: 'SELECT id, status FROM orders WHERE tenant_id = $1 LIMIT 5', params: [1] },
      { sql: 'SELECT * FROM orders' },
      { sql: 'SELECT id FROM users LIMIT 2' },
    ];
    const responses = await Promise.all(
      calls.map((call) =>
        rpc(baseUrl, 'tools/call', {
          name: 'execute_query',
          arguments: call.params === undefined ? { sql: call.sql } : { ...call },
        }),
      ),
    );
    const statuses = responses.map((response) => {
      expect(response.body.error).toBeUndefined();
      expect(response.headers.get('mcp-session-id')).toBeNull();
      return toolPayload(response.body.result as ToolCallResult | undefined).status;
    });
    expect(statuses).toEqual(['complete', 'ast_denied', 'complete', 'budget_denied', 'complete']);
  });
});
