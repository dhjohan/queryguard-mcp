import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Catalog } from '../../src/db/catalog.js';
import { createCatalog } from '../../src/db/catalog.js';
import { createDbPool } from '../../src/db/pool.js';
import { runExplainPreflight } from '../../src/guard/explain.js';
import { createPiiRuleResolver, loadPolicy, type Policy } from '../../src/policy/schema.js';

const policyPath = fileURLToPath(new URL('../../db/policy.yaml', import.meta.url));

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

describe('explain preflight (integration)', () => {
  let pool: ReturnType<typeof createDbPool>;
  let policy: Policy;
  let catalog: Catalog;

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
    policy = loadPolicy(policyPath);
    catalog = createCatalog(pool, { resolvePiiRule: createPiiRuleResolver(policy) });
  });

  afterAll(async () => {
    await pool.end();
  });

  it('denies a full scan of orders (Seq Scan over the block threshold)', async () => {
    const result = await runExplainPreflight('SELECT * FROM orders', { pool, policy, catalog });
    expect(result.verdict).toBe('DENY');
    expect(result.metrics.seqScanRows).toBe(250000);
  });

  it('allows an indexed lookup on users.id', async () => {
    const result = await runExplainPreflight('SELECT id FROM users WHERE id = 1', {
      pool,
      policy,
      catalog,
    });
    expect(result.verdict).toBe('ALLOW');
    expect(result.seqScans).toEqual([]);
    expect(result.hints).toEqual([]);
  });

  it('allows an audit_events filter below the seq scan block threshold and hints the missing index', async () => {
    const result = await runExplainPreflight(
      "SELECT * FROM audit_events WHERE event_type = 'login'",
      { pool, policy, catalog },
    );
    expect(result.verdict).toBe('ALLOW');
    expect(result.hints).toEqual([
      {
        schema: 'public',
        table: 'audit_events',
        column: 'event_type',
        reason: 'missing index on filtered column',
      },
    ]);
  });

  it('flags orders.status as a missing index (status filter uses a Seq Scan)', async () => {
    const result = await runExplainPreflight("SELECT * FROM orders WHERE status = 'pending'", {
      pool,
      policy,
      catalog,
    });
    expect(result.verdict).toBe('NEEDS_CONFIRMATION');
    expect(result.hints).toContainEqual({
      schema: 'public',
      table: 'orders',
      column: 'status',
      reason: 'missing index on filtered column',
    });
  });

  it('does not hint tenant_id on orders (indexed access)', async () => {
    const result = await runExplainPreflight('SELECT * FROM orders WHERE tenant_id = 1', {
      pool,
      policy,
      catalog,
    });
    expect(result.seqScans).toEqual([]);
    expect(result.hints).toEqual([]);
  });
});
