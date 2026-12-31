import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { checkPoolHealth, createDbPool } from '../../src/db/pool.js';
import { createHttpApp, type HttpApp } from '../../src/http.js';

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

describe('sandboxed Postgres role', () => {
  let pool: ReturnType<typeof createDbPool>;

  beforeAll(async () => {
    pool = createDbPool(connectionString);
    let currentUser: string | undefined;
    try {
      const { rows } = await pool.query<{ current_user: string }>('SELECT current_user');
      currentUser = rows[0]?.current_user;
    } catch (error) {
      throw new Error(
        'cannot reach the sandbox Postgres; start it with `docker compose up -d --wait`',
        { cause: error },
      );
    }
    // The destructive probes below must never touch a superuser connection.
    if (currentUser !== 'queryguard_ro') {
      throw new Error(`integration tests must run as queryguard_ro, got ${currentUser}`);
    }
  });

  afterAll(async () => {
    await pool.end();
  });

  it('applies the read-only role defaults', async () => {
    const { rows } = await pool.query<{
      tx_ro: string;
      statement_timeout: string;
      lock_timeout: string;
      idle_timeout: string;
    }>(
      "SELECT current_setting('transaction_read_only') AS tx_ro, current_setting('statement_timeout') AS statement_timeout, current_setting('lock_timeout') AS lock_timeout, current_setting('idle_in_transaction_session_timeout') AS idle_timeout",
    );
    expect(rows[0]).toEqual({
      tx_ro: 'on',
      statement_timeout: '3s',
      lock_timeout: '500ms',
      idle_timeout: '5s',
    });
  });

  it('allows reads of operational and masked columns', async () => {
    const { rows } = await pool.query<{ id: string; email: string; status: string }>(
      'SELECT id, email, status FROM users ORDER BY id LIMIT 1',
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]?.email).toContain('@example.com');
  });

  it.each([
    ['INSERT', "INSERT INTO tenants (name) VALUES ('forbidden')"],
    ['UPDATE', "UPDATE users SET status = 'disabled' WHERE id = 1"],
    ['DELETE', 'DELETE FROM users WHERE id = 1'],
    ['DDL', 'DROP TABLE payments'],
  ])('rejects %s in the read-only transaction', async (_label, sql) => {
    await expect(pool.query(sql)).rejects.toMatchObject({ code: '25006' });
  });

  it('cancels a long-running statement at statement_timeout', async () => {
    const startedAt = Date.now();
    await expect(pool.query('SELECT pg_sleep(10)')).rejects.toMatchObject({ code: '57014' });
    expect(Date.now() - startedAt).toBeLessThan(9_000);
  });

  it.each(['password_hash', 'ssn_encrypted'])('denies reading users.%s', async (column) => {
    await expect(pool.query(`SELECT ${column} FROM users LIMIT 1`)).rejects.toMatchObject({
      code: '42501',
    });
  });

  it('denies reading api_keys.secret_hash', async () => {
    await expect(pool.query('SELECT secret_hash FROM api_keys LIMIT 1')).rejects.toMatchObject({
      code: '42501',
    });
  });

  it('denies SELECT * on tables with revoked columns', async () => {
    await expect(pool.query('SELECT * FROM users LIMIT 1')).rejects.toMatchObject({
      code: '42501',
    });
  });

  it('seeds the expected dataset volumes', async () => {
    const { rows } = await pool.query<{ users: number; orders: number; audit_events: number }>(
      'SELECT (SELECT count(*)::int FROM users) AS users, (SELECT count(*)::int FROM orders) AS orders, (SELECT count(*)::int FROM audit_events) AS audit_events',
    );
    expect(rows[0]).toEqual({ users: 10_000, orders: 250_000, audit_events: 50_000 });
  });

  it('keeps audit_events(event_type) unindexed for EXPLAIN realism', async () => {
    const { rows } = await pool.query<{ indexdef: string }>(
      "SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'audit_events'",
    );
    expect(rows.some((row) => row.indexdef.includes('event_type'))).toBe(false);
  });

  describe('GET /readyz', () => {
    let app: HttpApp;
    let baseUrl: string;

    beforeAll(async () => {
      app = createHttpApp({ readinessCheck: () => checkPoolHealth(pool), rateLimiter: false });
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

    it('returns 200 once the pool can ping Postgres', async () => {
      const response = await fetch(`${baseUrl}/readyz`);
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ status: 'ready' });
    });
  });
});
