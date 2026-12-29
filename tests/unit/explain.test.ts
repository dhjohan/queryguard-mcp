import { fileURLToPath } from 'node:url';
import type { Pool } from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CatalogTable } from '../../src/db/catalog.js';
import {
  type CatalogTableLookup,
  collectIndexHints,
  collectSeqScans,
  computeBudgetMetrics,
  type PreflightDeps,
  PreflightError,
  parseExplainPlan,
  runExplainPreflight,
  type SeqScanNode,
} from '../../src/guard/explain.js';
import { logger } from '../../src/observability/logger.js';
import {
  type BudgetMetrics,
  type BudgetVerdict,
  evaluateBudgetVerdict,
  loadPolicy,
} from '../../src/policy/schema.js';

const policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));

afterEach(() => {
  vi.restoreAllMocks();
});

// `SELECT * FROM orders` — a single Seq Scan over the orders table.
const ordersRow = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Seq Scan',
          'Relation Name': 'orders',
          Alias: 'orders',
          'Total Cost': 4837,
          'Plan Rows': 250000,
        },
      },
    ],
  },
];

// `SELECT * FROM audit_events WHERE event_type = 'login'` — Seq Scan with a Filter.
const auditEventsRow = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Seq Scan',
          'Relation Name': 'audit_events',
          Alias: 'audit_events',
          'Total Cost': 1414,
          'Plan Rows': 9950,
          Filter: "(event_type = 'login'::text)",
        },
      },
    ],
  },
];

// A join: root Merge Join with two Index Scan children (no Seq Scans).
const joinRow = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Merge Join',
          'Total Cost': 15321.92,
          'Plan Rows': 125000,
          Plans: [
            { 'Node Type': 'Index Scan', 'Total Cost': 8838.42, 'Plan Rows': 250000 },
            { 'Node Type': 'Index Scan', 'Total Cost': 4296.29, 'Plan Rows': 125000 },
          ],
        },
      },
    ],
  },
];

// Phase 3c fixtures — realistic EXPLAIN (FORMAT JSON) plan trees exercised
// through the full verdict pipeline (parse → Seq Scans → metrics → verdict).

// A Hash Join whose inner child is a 250k-row Seq Scan: the Seq Scan exceeds
// block_seq_scan_over_rows, so the plan denies even though the root cost is
// only over the soft threshold.
const nestedSeqScanPlan = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Hash Join',
          'Total Cost': 8200.5,
          'Plan Rows': 25000,
          Plans: [
            {
              'Node Type': 'Seq Scan',
              'Relation Name': 'orders',
              'Total Cost': 4837,
              'Plan Rows': 250000,
            },
            {
              'Node Type': 'Index Scan',
              'Relation Name': 'users',
              'Total Cost': 3000,
              'Plan Rows': 25000,
            },
          ],
        },
      },
    ],
  },
];

// A cheap root (Aggregate over one row) with a 250k-row Seq Scan beneath it.
// Synthetic shape — a real PG InitPlan/SubPlan node carries "Parent
// Relationship" / "Subplan Name" — but it validly exercises "Seq Scan under a
// cheap root": the nested Seq Scan still denies on the block threshold.
const seqScanUnderCheapRootPlan = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Aggregate',
          'Total Cost': 4900,
          'Plan Rows': 1,
          Plans: [
            {
              'Node Type': 'Seq Scan',
              'Relation Name': 'orders',
              'Total Cost': 4837,
              'Plan Rows': 250000,
            },
          ],
        },
      },
    ],
  },
];

// An indexed plan (no Seq Scan) whose root cost spikes over hard_total_cost.
const costSpikeIndexedPlan = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Index Scan',
          'Relation Name': 'orders',
          'Total Cost': 75000,
          'Plan Rows': 50000,
        },
      },
    ],
  },
];

// An indexed plan in the soft zone: cost over soft_total_cost but within
// hard_total_cost, rows within soft_rows, no Seq Scan.
const softZoneIndexedPlan = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Index Scan',
          'Relation Name': 'orders',
          'Total Cost': 12500,
          'Plan Rows': 15000,
        },
      },
    ],
  },
];

/** Runs a plan fixture through the full verdict pipeline. */
function pipelineFor(rows: readonly unknown[]): {
  metrics: BudgetMetrics;
  verdict: BudgetVerdict;
} {
  const nodes = parseExplainPlan(rows);
  const root = nodes[0];
  if (root === undefined) {
    throw new Error('fixture produced no plan nodes');
  }
  const metrics = computeBudgetMetrics(root, collectSeqScans(nodes));
  return { metrics, verdict: evaluateBudgetVerdict(metrics, policy) };
}

function expectPreflightError(action: () => unknown, code: PreflightError['code']): void {
  try {
    action();
    throw new Error('expected a PreflightError');
  } catch (error) {
    expect(error).toBeInstanceOf(PreflightError);
    expect((error as PreflightError).code).toBe(code);
  }
}

function fakeCatalogTable(
  schema: string,
  table: string,
  indexColumns: readonly string[],
): CatalogTable {
  return {
    oid: 1,
    schema,
    table,
    kind: 'table',
    reltuples: 0,
    sizeBytes: 0,
    columns: [],
    indexes: indexColumns.map((column, index) => ({
      name: `idx_${index}`,
      columns: [column],
      unique: false,
    })),
  };
}

function fakeLookup(tables: ReadonlyMap<string, CatalogTable>): CatalogTableLookup {
  return {
    getTable: async (schema: string, table: string) => tables.get(`${schema}.${table}`),
  };
}

interface PoolRecorder {
  queries: string[];
  released: Array<Error | boolean | undefined>;
}

/**
 * A `Pool` whose single client records every query and release, so the
 * preflight's transaction lifecycle (BEGIN / SET LOCAL / EXPLAIN / ROLLBACK /
 * release) can be asserted. `fail.query` makes every query throw; `fail.rollback`
 * makes only the ROLLBACK throw.
 */
function recordingPool(
  recorder: PoolRecorder,
  fail: { query?: boolean; rollback?: boolean } = {},
): Pool {
  const client = {
    query: async (sql: string) => {
      recorder.queries.push(sql);
      if (fail.query) {
        throw new Error('query failed');
      }
      if (sql === 'ROLLBACK' && fail.rollback) {
        throw new Error('rollback failed');
      }
      return sql.startsWith('EXPLAIN') ? { rows: ordersRow } : { rows: [] };
    },
    release: (error?: Error | boolean) => {
      recorder.released.push(error);
    },
  };
  return { connect: async () => client } as unknown as Pool;
}

describe('Phase 3a — explain preflight unit suite', () => {
  describe('parseExplainPlan', () => {
    it('parses a simple Seq Scan row', () => {
      const nodes = parseExplainPlan(ordersRow);
      expect(nodes).toHaveLength(1);
      const root = nodes[0];
      expect(root?.nodeType).toBe('Seq Scan');
      expect(root?.totalCost).toBe(4837);
      expect(root?.planRows).toBe(250000);
      expect(root?.relationName).toBe('orders');
      expect(root?.alias).toBe('orders');
      expect(root?.children).toEqual([]);
    });

    it('parses nested children from "Plans"', () => {
      const nodes = parseExplainPlan(joinRow);
      const root = nodes[0];
      expect(root?.nodeType).toBe('Merge Join');
      expect(root?.children).toHaveLength(2);
      expect(root?.children[0]?.nodeType).toBe('Index Scan');
      expect(root?.children[1]?.nodeType).toBe('Index Scan');
    });

    it('maps the Seq Scan filter', () => {
      const nodes = parseExplainPlan(auditEventsRow);
      const root = nodes[0];
      expect(root?.filter).toBe("(event_type = 'login'::text)");
    });

    it('throws missing_plan_rows for empty rows', () => {
      expectPreflightError(() => parseExplainPlan([]), 'missing_plan_rows');
    });

    it('throws unparseable_plan for a row without QUERY PLAN', () => {
      expectPreflightError(() => parseExplainPlan([{}]), 'unparseable_plan');
    });

    it('throws unparseable_plan for an entry without a Plan', () => {
      expectPreflightError(() => parseExplainPlan([{ 'QUERY PLAN': [{}] }]), 'unparseable_plan');
    });

    it('throws missing_root_metrics when the root lacks Total Cost/Plan Rows', () => {
      const badRow = [{ 'QUERY PLAN': [{ Plan: { 'Node Type': 'Seq Scan' } }] }];
      expectPreflightError(() => parseExplainPlan(badRow), 'missing_root_metrics');
    });

    it('throws unparseable_plan when a child lacks Total Cost/Plan Rows', () => {
      const badRow = [
        {
          'QUERY PLAN': [
            {
              Plan: {
                'Node Type': 'Seq Scan',
                'Total Cost': 1,
                'Plan Rows': 2,
                Plans: [{ 'Node Type': 'Index Scan', 'Total Cost': 1 }],
              },
            },
          ],
        },
      ];
      expectPreflightError(() => parseExplainPlan(badRow), 'unparseable_plan');
    });
  });

  describe('collectSeqScans', () => {
    it('collects Seq Scans recursively', () => {
      const nodes = parseExplainPlan(ordersRow);
      const seqScans = collectSeqScans(nodes);
      expect(seqScans).toHaveLength(1);
      expect(seqScans[0]?.relationName).toBe('orders');
      expect(seqScans[0]?.planRows).toBe(250000);
      expect(seqScans[0]?.filter).toBeUndefined();
    });

    it('carries the filter onto the Seq Scan node', () => {
      const nodes = parseExplainPlan(auditEventsRow);
      const seqScans = collectSeqScans(nodes);
      expect(seqScans[0]?.filter).toBe("(event_type = 'login'::text)");
    });

    it('finds no Seq Scans in a plan without Seq Scans', () => {
      const nodes = parseExplainPlan(joinRow);
      expect(collectSeqScans(nodes)).toEqual([]);
    });
  });

  describe('computeBudgetMetrics', () => {
    it('uses the root node cost/rows and the max Seq Scan rows', () => {
      const nodes = parseExplainPlan(ordersRow);
      const root = nodes[0];
      if (root === undefined) {
        throw new Error('missing root');
      }
      const seqScans = collectSeqScans(nodes);
      const metrics = computeBudgetMetrics(root, seqScans);
      expect(metrics).toEqual({ totalCost: 4837, rows: 250000, seqScanRows: 250000 });
    });

    it('reports seqScanRows 0 when there is no Seq Scan', () => {
      const nodes = parseExplainPlan(joinRow);
      const root = nodes[0];
      if (root === undefined) {
        throw new Error('missing root');
      }
      const seqScans = collectSeqScans(nodes);
      const metrics = computeBudgetMetrics(root, seqScans);
      expect(metrics).toEqual({ totalCost: 15321.92, rows: 125000, seqScanRows: 0 });
    });
  });

  describe('collectIndexHints', () => {
    it('flags filtered columns missing from the catalog indexes', async () => {
      const tables = new Map<string, CatalogTable>([
        ['public.audit_events', fakeCatalogTable('public', 'audit_events', ['id'])],
      ]);
      const lookup = fakeLookup(tables);
      const seqScans: readonly SeqScanNode[] = [
        { relationName: 'audit_events', planRows: 9950, filter: "(event_type = 'login'::text)" },
      ];
      const hints = await collectIndexHints(seqScans, lookup, ['public']);
      expect(hints).toHaveLength(1);
      expect(hints[0]).toMatchObject({
        schema: 'public',
        table: 'audit_events',
        column: 'event_type',
      });
    });

    it('does not flag filtered columns that have an index', async () => {
      const tables = new Map<string, CatalogTable>([
        ['public.orders', fakeCatalogTable('public', 'orders', ['id', 'tenant_id', 'user_id'])],
      ]);
      const lookup = fakeLookup(tables);
      const seqScans: readonly SeqScanNode[] = [
        { relationName: 'orders', planRows: 62917, filter: '(tenant_id = 1)' },
      ];
      const hints = await collectIndexHints(seqScans, lookup, ['public']);
      expect(hints).toEqual([]);
    });

    it('ignores Seq Scans without a filter', async () => {
      const tables = new Map<string, CatalogTable>([
        ['public.orders', fakeCatalogTable('public', 'orders', [])],
      ]);
      const lookup = fakeLookup(tables);
      const seqScans: readonly SeqScanNode[] = [{ relationName: 'orders', planRows: 250000 }];
      const hints = await collectIndexHints(seqScans, lookup, ['public']);
      expect(hints).toEqual([]);
    });

    it('extracts every filtered column and ignores literal contents', async () => {
      const tables = new Map<string, CatalogTable>([
        ['public.audit_events', fakeCatalogTable('public', 'audit_events', ['id'])],
      ]);
      const lookup = fakeLookup(tables);
      const seqScans: readonly SeqScanNode[] = [
        {
          relationName: 'audit_events',
          planRows: 50000,
          filter:
            "((event_type = 'login'::text) AND (actor <> 'foo = bar'::text) AND (tenant_id = 1))",
        },
      ];
      const hints = await collectIndexHints(seqScans, lookup, ['public']);
      // Global matching finds all three filtered columns; the `'foo = bar'`
      // literal contributes no phantom column, and no SQL keyword is emitted.
      const columns = hints.map((hint) => hint.column).sort();
      expect(columns).toEqual(['actor', 'event_type', 'tenant_id']);
    });
  });

  describe('runExplainPreflight', () => {
    it('rejects when the policy is missing', async () => {
      const deps: PreflightDeps = { pool: undefined as unknown as Pool };
      await expect(runExplainPreflight('SELECT 1', deps)).rejects.toMatchObject({
        code: 'policy_missing',
      });
    });

    it('rolls back the read-only transaction and releases the connection', async () => {
      const recorder: PoolRecorder = { queries: [], released: [] };
      const result = await runExplainPreflight('SELECT id FROM users', {
        pool: recordingPool(recorder),
        policy,
      });
      expect(result.metrics.totalCost).toBe(4837);
      expect(recorder.queries).toEqual([
        'BEGIN READ ONLY',
        expect.stringMatching(/^SET LOCAL statement_timeout = /),
        'EXPLAIN (FORMAT JSON) SELECT id FROM users',
        'ROLLBACK',
      ]);
      expect(recorder.released).toEqual([undefined]);
    });

    it('destroys the connection when ROLLBACK fails', async () => {
      vi.spyOn(logger, 'error').mockImplementation(() => undefined);
      const recorder: PoolRecorder = { queries: [], released: [] };
      const result = await runExplainPreflight('SELECT id FROM users', {
        pool: recordingPool(recorder, { rollback: true }),
        policy,
      });
      // The EXPLAIN still succeeded, so the verdict is returned …
      expect(result.metrics.totalCost).toBe(4837);
      // … but the now-dirty connection is destroyed (release receives an Error).
      expect(recorder.released).toHaveLength(1);
      expect(recorder.released[0]).toBeInstanceOf(Error);
    });

    it('never logs the SQL text on a db error', async () => {
      const errorSpy = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
      const client = {
        query: async (sql: string) => {
          if (sql.startsWith('EXPLAIN')) {
            throw new Error('connection reset by peer');
          }
          return { rows: [] };
        },
        release: () => undefined,
      };
      const pool = { connect: async () => client } as unknown as Pool;
      const sql = 'SELECT email FROM users WHERE email LIKE $1';
      await expect(runExplainPreflight(sql, { pool, policy })).rejects.toMatchObject({
        code: 'db_error',
      });
      const logged = JSON.stringify(errorSpy.mock.calls);
      expect(logged).not.toContain('SELECT email');
      expect(logged).not.toContain('email LIKE');
      // Only the fingerprint (never the SQL) is logged.
      expect(logged).toContain('sqlFingerprint');
    });
  });
});

describe('Phase 3c — verdict pipeline fixtures', () => {
  it('denies a nested Seq Scan over the block threshold', () => {
    const { metrics, verdict } = pipelineFor(nestedSeqScanPlan);
    expect(metrics).toEqual({ totalCost: 8200.5, rows: 25000, seqScanRows: 250000 });
    expect(verdict).toBe('DENY');
  });

  it('denies a Seq Scan under a cheap root (nested, not root cost)', () => {
    const { metrics, verdict } = pipelineFor(seqScanUnderCheapRootPlan);
    expect(metrics).toEqual({ totalCost: 4900, rows: 1, seqScanRows: 250000 });
    expect(verdict).toBe('DENY');
  });

  it('denies a cost spike over hard_total_cost', () => {
    const { metrics, verdict } = pipelineFor(costSpikeIndexedPlan);
    expect(metrics).toEqual({ totalCost: 75000, rows: 50000, seqScanRows: 0 });
    expect(verdict).toBe('DENY');
  });

  it('needs confirmation in the soft cost zone', () => {
    const { metrics, verdict } = pipelineFor(softZoneIndexedPlan);
    expect(metrics).toEqual({ totalCost: 12500, rows: 15000, seqScanRows: 0 });
    expect(verdict).toBe('NEEDS_CONFIRMATION');
  });
});
