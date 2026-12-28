import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type Catalog, createCatalog, type PiiRuleContext } from '../../src/db/catalog.js';
import { createDbPool } from '../../src/db/pool.js';

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

const piiRules: Record<string, string> = {
  'public.users.email': 'mask_email',
  'public.users.phone': 'mask_phone',
  'public.users.full_name': 'initials',
  'public.users.password_hash': 'hard_deny',
  'public.users.ssn_encrypted': 'hard_deny',
  'public.api_keys.secret_hash': 'hard_deny',
};

const resolvePiiRule = ({ schema, table, column }: PiiRuleContext): string | null =>
  piiRules[`${schema}.${table}.${column}`] ?? null;

describe('catalog introspection', () => {
  let pool: ReturnType<typeof createDbPool>;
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
    catalog = createCatalog(pool, { resolvePiiRule });
  });

  afterAll(async () => {
    await pool.end();
  });

  it('builds table and column metadata', async () => {
    const orders = await catalog.getTable('public', 'orders');
    expect(orders).toBeDefined();
    expect(orders?.kind).toBe('table');
    expect(orders?.reltuples).toBeGreaterThan(0);
    expect(orders?.sizeBytes).toBeGreaterThan(0);
    expect(orders?.columns.find((column) => column.column === 'total_cents')).toMatchObject({
      dataType: 'integer',
      nullable: false,
    });
  });

  it('describes revoked columns without needing SELECT on them', async () => {
    const users = await catalog.getTable('public', 'users');
    const password = users?.columns.find((column) => column.column === 'password_hash');
    expect(password?.piiRule).toBe('hard_deny');
    expect(users?.columns.find((column) => column.column === 'email')?.piiRule).toBe('mask_email');

    if (!users || !password) {
      throw new Error('users.password_hash missing from catalog');
    }
    const byOid = await catalog.getColumn(users.oid, password.attnum);
    expect(byOid?.column).toBe('password_hash');

    const apiKeys = await catalog.getTable('public', 'api_keys');
    expect(apiKeys?.columns.find((column) => column.column === 'secret_hash')?.piiRule).toBe(
      'hard_deny',
    );
  });

  it('captures indexes, including the deliberately missing audit index', async () => {
    const users = await catalog.getTable('public', 'users');
    expect(users?.indexes.find((index) => index.name === 'users_email_key')).toEqual({
      name: 'users_email_key',
      columns: ['email'],
      unique: true,
    });

    const audit = await catalog.getTable('public', 'audit_events');
    expect(audit?.indexes.some((index) => index.columns.includes('event_type'))).toBe(false);
  });

  it('lists every seeded relation', async () => {
    for (const table of [
      'tenants',
      'users',
      'orders',
      'order_items',
      'payments',
      'audit_events',
      'api_keys',
    ]) {
      expect(await catalog.getTable('public', table)).toBeDefined();
    }
  });

  it('returns undefined for unknown relations and columns', async () => {
    expect(await catalog.getTable('public', 'does_not_exist')).toBeUndefined();
    expect(await catalog.getColumn(2_147_483_647, 1)).toBeUndefined();
  });

  it('caches within the TTL and refreshes on demand', async () => {
    const first = await catalog.getSnapshot();
    expect(await catalog.getSnapshot()).toBe(first);

    const refreshed = await catalog.refresh();
    expect(refreshed).not.toBe(first);
    expect(refreshed.loadedAt.getTime()).toBeGreaterThanOrEqual(first.loadedAt.getTime());
  });

  it('coalesces concurrent snapshot reads into one refresh', async () => {
    const uncached = createCatalog(pool, { ttlMs: 60_000, resolvePiiRule });
    const [first, second] = await Promise.all([uncached.getSnapshot(), uncached.getSnapshot()]);
    expect(second).toBe(first);
  });

  it('reloads once the TTL has elapsed', async () => {
    const expiring = createCatalog(pool, { ttlMs: 0, resolvePiiRule });
    const first = await expiring.getSnapshot();
    const second = await expiring.getSnapshot();
    expect(second).not.toBe(first);
  });
});
