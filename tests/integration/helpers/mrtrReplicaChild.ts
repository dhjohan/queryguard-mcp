import { fileURLToPath } from 'node:url';
import { createCatalog } from '../../../src/db/catalog.js';
import { createDbPool } from '../../../src/db/pool.js';
import { createHttpApp } from '../../../src/http.js';
import { createMrtrRequestState } from '../../../src/mcp/requestState.js';
import { createPiiRuleResolver, loadPolicy, type Policy } from '../../../src/policy/schema.js';

/**
 * Phase 5b two-replica helper: a standalone serving process for the
 * cross-process `requestState` test. The test spawns two of these sharing
 * ONLY `MRTR_HMAC_SECRET` (+ `DATABASE_URL`), mints an approval on replica A,
 * and retries on replica B — proving verification is key-based, not
 * process-local (`PLAN.md` Phase 5 item 4).
 *
 * Contract: prints one JSON line `{"port":<n>}` on stdout once listening,
 * then stays alive until killed. The strict `soft_total_cost: 50` override
 * mirrors the parent suite's strict policy so the audit 'login' query lands
 * in the soft zone on every replica.
 */

const databaseUrl = process.env.DATABASE_URL;
if (databaseUrl === undefined || databaseUrl === '') {
  throw new Error('mrtrReplicaChild requires DATABASE_URL');
}
const secret = process.env.MRTR_HMAC_SECRET;
if (secret === undefined || secret === '') {
  throw new Error('mrtrReplicaChild requires MRTR_HMAC_SECRET');
}

const policyPath =
  process.env.POLICY_PATH ?? fileURLToPath(new URL('../../../db/policy.yaml', import.meta.url));
const policy = loadPolicy(policyPath);
const strictPolicy: Policy = {
  ...policy,
  budgets: { ...policy.budgets, soft_total_cost: 50 },
};

const pool = createDbPool(databaseUrl);
const catalog = createCatalog(pool, { resolvePiiRule: createPiiRuleResolver(policy) });
const mrtr = createMrtrRequestState({ MRTR_HMAC_SECRET: secret });
if (mrtr === undefined) {
  throw new Error('mrtrReplicaChild: MRTR_HMAC_SECRET is empty');
}

const app = createHttpApp({
  rateLimiter: false,
  serverDeps: {
    pool,
    policy: strictPolicy,
    catalog,
    mrtr,
  },
});

app.server.listen(0, () => {
  const address = app.server.address();
  const port = typeof address === 'object' && address !== null ? address.port : -1;
  process.stdout.write(`${JSON.stringify({ port })}\n`);
});
