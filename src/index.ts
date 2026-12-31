import { fileURLToPath } from 'node:url';
import { createAuthRuntime, loadAuthConfig } from './auth/jwt.js';
import { createCatalog } from './db/catalog.js';
import { checkPoolHealth, createDbPool } from './db/pool.js';
import { createHttpApp, type HttpAppOptions } from './http.js';
import { createMrtrRequestState } from './mcp/requestState.js';
import { logger } from './observability/logger.js';
import { metrics } from './observability/metrics.js';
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

// Bearer authentication (PLAN.md Phase 6a). When every AUTH_* variable is
// set, the MCP route requires a valid token (RFC 6750/8707/9728). Fully unset
// disables the gate in development; NODE_ENV=production without them fails
// startup (loadAuthConfig throws - fail closed). Partial or malformed config
// always throws.
const authConfig = loadAuthConfig();
const auth = authConfig !== undefined ? createAuthRuntime(authConfig) : undefined;
logger.info({ auth: auth !== undefined ? 'enabled' : 'disabled' }, 'bearer auth posture resolved');

// The auth gate is wired even when the pool is absent, so an unauthenticated
// probe never reaches the MCP router. The metrics registry is always wired;
// the /metrics route answers 404 without a METRICS_TOKEN (fail closed).
const metricsToken = process.env.METRICS_TOKEN;
const appOptions: HttpAppOptions = {
  ...(pool && catalog
    ? {
        readinessCheck: () => checkPoolHealth(pool),
        serverDeps: {
          pool,
          policy,
          catalog,
          ...(mrtr !== undefined ? { mrtr } : {}),
        },
      }
    : {}),
  ...(auth !== undefined ? { auth } : {}),
  metrics,
  ...(metricsToken !== undefined && metricsToken !== '' ? { metricsToken } : {}),
};
const app = createHttpApp(appOptions);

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
