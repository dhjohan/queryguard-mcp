import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Catalog } from '../../src/db/catalog.js';
import { createCatalog } from '../../src/db/catalog.js';
import { createDbPool } from '../../src/db/pool.js';
import { createPiiRuleResolver, loadPolicy } from '../../src/policy/schema.js';

const policyPath = fileURLToPath(new URL('../../db/policy.yaml', import.meta.url));

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

/**
 * End-to-end proof of the Phase 1c injection contract: the canonical
 * `db/policy.yaml` loads through the Zod schema, its resolver is handed to
 * `createCatalog`, and the live catalog classifies columns exactly as the
 * policy declares — without `src/db` importing `src/policy`.
 */
describe('policy-driven catalog PII resolution', () => {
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
    const policy = loadPolicy(policyPath);
    catalog = createCatalog(pool, { resolvePiiRule: createPiiRuleResolver(policy) });
  });

  afterAll(async () => {
    await pool.end();
  });

  it('classifies masked PII columns from the policy file', async () => {
    const users = await catalog.getTable('public', 'users');
    expect(users?.columns.find((column) => column.column === 'email')?.piiRule).toBe('mask_email');
    expect(users?.columns.find((column) => column.column === 'phone')?.piiRule).toBe('mask_phone');
    expect(users?.columns.find((column) => column.column === 'full_name')?.piiRule).toBe(
      'initials',
    );
  });

  it('classifies hard-secret columns as hard_deny', async () => {
    const users = await catalog.getTable('public', 'users');
    expect(users?.columns.find((column) => column.column === 'password_hash')?.piiRule).toBe(
      'hard_deny',
    );
    expect(users?.columns.find((column) => column.column === 'ssn_encrypted')?.piiRule).toBe(
      'hard_deny',
    );
    const apiKeys = await catalog.getTable('public', 'api_keys');
    expect(apiKeys?.columns.find((column) => column.column === 'secret_hash')?.piiRule).toBe(
      'hard_deny',
    );
  });

  it('leaves operational columns unclassified', async () => {
    const orders = await catalog.getTable('public', 'orders');
    expect(orders?.columns.find((column) => column.column === 'total_cents')?.piiRule).toBeNull();
    const audit = await catalog.getTable('public', 'audit_events');
    expect(audit?.columns.find((column) => column.column === 'event_type')?.piiRule).toBeNull();
  });
});
