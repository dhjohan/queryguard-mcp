import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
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
  });

  describe('runExplainPreflight', () => {
    it('rejects when the policy is missing', async () => {
      const deps: PreflightDeps = { pool: undefined as unknown as Pool };
      await expect(runExplainPreflight('SELECT 1', deps)).rejects.toMatchObject({
        code: 'policy_missing',
      });
    });
  });
});
