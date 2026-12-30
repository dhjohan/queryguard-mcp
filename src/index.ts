import { fileURLToPath } from 'node:url';
import { createCatalog } from './db/catalog.js';
import { checkPoolHealth, createDbPool } from './db/pool.js';
import { createHttpApp } from './http.js';
import { createMrtrRequestState } from './mcp/requestState.js';
import { logger } from './observability/logger.js';
import { createPiiRuleResolver, loadPolicy } from './policy/schema.js';

const port = Number(process.env.PORT ?? 3000);
const policyPath =
  process.env.POLICY_PATH ?? fileURLToPath(new URL('../db/policy.yaml', import.meta.url));
const policy = loadPolicy(policyPath);
const databaseUrl = process.env.DATABASE_URL;
const pool = databaseUrl ? createDbPool(databaseUrl) : undefined;

if (!pool) {
  logger.warn('DATABASE_URL is not set; /readyz will report not_ready and DB tools are disabled');
}

const catalog = pool
  ? createCatalog(pool, { resolvePiiRule: createPiiRuleResolver(policy) })
  : undefined;

// MRTR `input_required` approvals (PLAN.md Phase 5). Absent MRTR_HMAC_SECRET
// disables the flow (soft-budget queries keep their structured refusal); a
// malformed secret fails startup via the codec's RangeError.
const mrtr = createMrtrRequestState();

const app = createHttpApp(
  pool && catalog
    ? {
        readinessCheck: () => checkPoolHealth(pool),
        serverDeps: {
          pool,
          policy,
          catalog,
          ...(mrtr !== undefined ? { mrtr } : {}),
        },
      }
    : {},
);

app.server.listen(port, () => {
  logger.info({ port }, 'queryguard-mcp listening');
});

const shutdown = (signal: 'SIGINT' | 'SIGTERM'): void => {
  logger.info({ signal }, 'shutdown requested');
  app.server.close(() => {
    void (async () => {
      try {
        await app.close();
        if (pool) {
          await pool.end();
        }
        process.exit(0);
      } catch (error) {
        logger.error({ err: error }, 'shutdown failed');
        process.exit(1);
      }
    })();
  });
  // Drop idle keep-alive connections so close() completes promptly.
  app.server.closeIdleConnections();
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
