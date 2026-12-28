import { Pool, type PoolConfig } from 'pg';
import { logger } from '../observability/logger.js';

/**
 * Creates the read-only Postgres pool. This module is the only runtime place in
 * `src/` that imports `pg`; `catalog.ts` uses type-only imports. Callers receive
 * the pool or a probe closure by injection.
 */
export function createDbPool(connectionString: string): Pool {
  const config: PoolConfig = {
    connectionString,
    application_name: 'queryguard-mcp',
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 2_000,
  };
  const pool = new Pool(config);
  pool.on('error', (error) => {
    logger.error({ err: error }, 'idle Postgres client error');
  });
  return pool;
}

/** Readiness probe: a cheap round-trip that proves the pool can serve queries. */
export async function checkPoolHealth(pool: Pool): Promise<boolean> {
  try {
    await pool.query('SELECT 1');
    return true;
  } catch (error) {
    logger.warn({ err: error }, 'Postgres readiness probe failed');
    return false;
  }
}
