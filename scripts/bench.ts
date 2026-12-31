/**
 * Phase 7 latency breakdown bench (`PLAN.md` Phase 7 item 3).
 *
 * Measures per-stage wall-clock latency of the guard pipeline against the live
 * sandbox Postgres: AST parse + firewall, EXPLAIN cost-budget preflight,
 * cursor execution, output redaction, and the full pipeline path.
 *
 * Read-only by construction: only SELECTs, the `queryguard_ro` role,
 * `BEGIN READ ONLY` under the hood. No writes, ever.
 *
 * Usage:
 *   docker compose up -d --wait   # sandbox on :5432
 *   npm run bench
 *
 * Env:
 *   DATABASE_URL        (default: postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard)
 *   POLICY_PATH         (default: ../db/policy.yaml relative to this script)
 *   BENCH_ITERATIONS    (default: 200)
 *   BENCH_WARMUP        (default: 25)
 *
 * Numbers are machine-specific — treat them as indicative for THIS machine,
 * and reproduce locally rather than quoting them as universal.
 */

// Imported dynamically inside main() AFTER LOG_LEVEL is set, so the pipeline's
// pino logs (INFO per execution) don't drown the table output. Audit records
// still emit (by design they are not dropped); set LOG_LEVEL explicitly to
// change the app logger.
process.env.LOG_LEVEL = process.env.LOG_LEVEL ?? 'warn';

import { arch, cpus, platform, release } from 'node:os';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const BENCH_SQL = 'SELECT id, email, full_name FROM users u WHERE u.tenant_id = 1 LIMIT 50';

const iterations = Number(process.env.BENCH_ITERATIONS ?? 200);
const warmup = Number(process.env.BENCH_WARMUP ?? 25);
const databaseUrl =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';
const policyPath =
  process.env.POLICY_PATH ?? fileURLToPath(new URL('../db/policy.yaml', import.meta.url));

function percentileNearestRank(sorted: readonly number[], percentile: number): number {
  const rank = Math.ceil((percentile / 100) * sorted.length);
  const index = Math.max(0, Math.min(sorted.length - 1, rank - 1));
  return sorted[index] ?? 0;
}

function summarize(samples: readonly number[]): {
  n: number;
  p50: number;
  p95: number;
  p99: number;
  min: number;
  max: number;
  mean: number;
} {
  const sorted = [...samples].sort((a, b) => a - b);
  const total = sorted.reduce((acc, value) => acc + value, 0);
  return {
    n: sorted.length,
    p50: percentileNearestRank(sorted, 50),
    p95: percentileNearestRank(sorted, 95),
    p99: percentileNearestRank(sorted, 99),
    min: sorted[0] ?? 0,
    max: sorted[sorted.length - 1] ?? 0,
    mean: total / (sorted.length || 1),
  };
}

async function timedStage(
  name: string,
  fn: () => Promise<unknown>,
  warmupIterations: number,
  measuredIterations: number,
): Promise<{ name: string } & ReturnType<typeof summarize>> {
  for (let i = 0; i < warmupIterations; i += 1) {
    await fn();
  }
  const samples: number[] = [];
  for (let i = 0; i < measuredIterations; i += 1) {
    const start = performance.now();
    await fn();
    samples.push(performance.now() - start);
  }
  return { name, ...summarize(samples) };
}

async function main(): Promise<void> {
  const [
    { createDbPool },
    { createCatalog },
    { executeReadOnlyQuery },
    { computeSqlFingerprint, runExplainPreflight },
    { runExecutePipeline },
    { redactResult },
    { createPiiRuleResolver, loadPolicy },
    { validateQuery },
  ] = await Promise.all([
    import('../src/db/pool.js'),
    import('../src/db/catalog.js'),
    import('../src/db/executor.js'),
    import('../src/guard/explain.js'),
    import('../src/guard/queryPipeline.js'),
    import('../src/guard/redactor.js'),
    import('../src/policy/schema.js'),
    import('../src/policy/astFirewall.js'),
  ]);
  const policy = loadPolicy(policyPath);
  const sqlFingerprint = computeSqlFingerprint(BENCH_SQL);
  const pool = createDbPool(databaseUrl);
  // Fail fast with a clear message when the sandbox is down.
  try {
    await pool.query('SELECT 1');
  } catch (error) {
    console.error('cannot reach Postgres — start the sandbox: docker compose up -d --wait');
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  }
  const catalog = createCatalog(pool, { resolvePiiRule: createPiiRuleResolver(policy) });
  await catalog.refresh();

  const cpuInfo = cpus()[0];
  console.log('queryguard-mcp latency breakdown bench');
  console.log(`node=${process.version} platform=${platform()} ${arch()} ${release()}`);
  console.log(`cpu=${cpuInfo?.model ?? 'unknown'} cores=${cpus().length}`);
  console.log(`sql=${BENCH_SQL}`);
  console.log(`iterations=${iterations} warmup=${warmup}`);
  console.log(
    `policy soft_total_cost=${policy.budgets.soft_total_cost} hard_total_cost=${policy.budgets.hard_total_cost} statement_timeout_ms=${policy.limits.statement_timeout_ms}`,
  );
  console.log('(nearest-rank percentiles; machine-specific, indicative only)\n');

  const results = [];
  results.push(
    await timedStage('ast_parse', () => validateQuery(BENCH_SQL, policy), warmup, iterations),
  );
  results.push(
    await timedStage(
      'explain_preflight',
      () => runExplainPreflight(BENCH_SQL, { pool, policy, catalog }),
      warmup,
      iterations,
    ),
  );
  results.push(
    await timedStage(
      'execute_cursor',
      () =>
        executeReadOnlyQuery(pool, BENCH_SQL, {
          limit: 50,
          statementTimeoutMs: policy.limits.statement_timeout_ms,
          sqlFingerprint,
        }),
      warmup,
      iterations,
    ),
  );
  // Redact a pre-fetched result; execution cost is measured by the previous row.
  const prefetch = await executeReadOnlyQuery(pool, BENCH_SQL, {
    limit: 50,
    statementTimeoutMs: policy.limits.statement_timeout_ms,
    sqlFingerprint,
  });
  results.push(
    await timedStage(
      'redact_mask',
      () => redactResult({ fields: prefetch.fields, rows: prefetch.rows }, { policy, catalog }),
      warmup,
      iterations,
    ),
  );
  results.push(
    await timedStage(
      'full_pipeline',
      () => runExecutePipeline(BENCH_SQL, { pool, policy, catalog }),
      warmup,
      iterations,
    ),
  );

  const header = [
    'stage'.padEnd(18),
    'n'.padStart(4),
    'p50(ms)'.padStart(9),
    'p95(ms)'.padStart(9),
    'p99(ms)'.padStart(9),
    'min(ms)'.padStart(9),
    'max(ms)'.padStart(9),
    'mean(ms)'.padStart(9),
  ].join(' ');
  console.log(header);
  console.log('-'.repeat(header.length));
  for (const row of results) {
    console.log(
      [
        row.name.padEnd(18),
        String(row.n).padStart(4),
        row.p50.toFixed(2).padStart(9),
        row.p95.toFixed(2).padStart(9),
        row.p99.toFixed(2).padStart(9),
        row.min.toFixed(2).padStart(9),
        row.max.toFixed(2).padStart(9),
        row.mean.toFixed(2).padStart(9),
      ].join(' '),
    );
  }

  await pool.end();
}

main().catch((error: unknown) => {
  console.error('bench crashed:', error instanceof Error ? (error.stack ?? error.message) : error);
  process.exit(1);
});
