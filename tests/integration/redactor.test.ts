import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Catalog } from '../../src/db/catalog.js';
import { createCatalog } from '../../src/db/catalog.js';
import { createDbPool } from '../../src/db/pool.js';
import { redactResult } from '../../src/guard/redactor.js';
import { createPiiRuleResolver, loadPolicy, type Policy } from '../../src/policy/schema.js';

const policyPath = fileURLToPath(new URL('../../db/policy.yaml', import.meta.url));

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

describe('redactor (integration)', () => {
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

  it('masks PII columns resolved through result field OIDs', async () => {
    const result = await pool.query('SELECT id, email, phone, full_name FROM users LIMIT 1');
    const redacted = await redactResult(
      { fields: result.fields, rows: result.rows },
      { policy, catalog },
    );
    expect(redacted.rows).toHaveLength(1);
    expect(redacted.rows[0]?.email).toBe('u***@example.com');
    expect(redacted.rows[0]?.phone).toBe('***-***-0001');
    expect(redacted.rows[0]?.full_name).toBe('U 1');
    expect(redacted.maskedColumns).toEqual([
      'public.users.email',
      'public.users.phone',
      'public.users.full_name',
    ]);
    expect(redacted.truncated).toBe(false);
  });

  it('truncates rows above max_row_limit with reason row_cap', async () => {
    const result = await pool.query('SELECT id FROM users');
    const redacted = await redactResult(
      { fields: result.fields, rows: result.rows },
      { policy, catalog },
    );
    expect(redacted.rows).toHaveLength(policy.limits.max_row_limit);
    expect(redacted.truncated).toBe(true);
    expect(redacted.truncation_reason).toBe('row_cap');
  });
});
