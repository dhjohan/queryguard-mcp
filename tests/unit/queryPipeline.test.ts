import { fileURLToPath } from 'node:url';
import type { Pool, PoolClient } from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Catalog, CatalogColumn } from '../../src/db/catalog.js';
import { executeReadOnlyQuery, QueryExecutionError } from '../../src/db/executor.js';
import { computeSqlFingerprint } from '../../src/guard/explain.js';
import {
  type PipelineDeps,
  runExecutePipeline,
  runExplainPipeline,
} from '../../src/guard/queryPipeline.js';
import { logger } from '../../src/observability/logger.js';
import { loadPolicy } from '../../src/policy/schema.js';

/**
 * Phase 4a unit suite: the defense-in-depth query pipeline
 * (AST firewall -> EXPLAIN preflight -> NO SCROLL cursor executor -> OID
 * redactor) against a recording pool stub and a fake catalog.
 */

const policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));

afterEach(() => {
  vi.restoreAllMocks();
});

const USERS_OID = 16396;

function column(
  tableOid: number,
  attnum: number,
  schema: string,
  table: string,
  name: string,
  piiRule: string | null,
): CatalogColumn {
  return {
    tableOid,
    attnum,
    schema,
    table,
    column: name,
    dataType: 'text',
    nullable: true,
    piiRule,
  };
}

function fakeCatalog(columns: ReadonlyMap<string, CatalogColumn>): Catalog {
  return {
    getSnapshot: async () => ({ loadedAt: new Date(), columns: new Map(), tables: new Map() }),
    refresh: async () => {
      throw new Error('not used');
    },
    getTable: async () => undefined,
    getColumn: async (tableOid: number, attnum: number) => columns.get(`${tableOid}:${attnum}`),
  };
}

function usersColumns(): Map<string, CatalogColumn> {
  return new Map([
    [`${USERS_OID}:1`, column(USERS_OID, 1, 'public', 'users', 'id', null)],
    [`${USERS_OID}:3`, column(USERS_OID, 3, 'public', 'users', 'email', 'mask_email')],
    [`${USERS_OID}:7`, column(USERS_OID, 7, 'public', 'users', 'password_hash', 'hard_deny')],
  ]);
}

// A cheap indexed plan: under every soft threshold -> ALLOW.
const cheapAllowRows = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Index Scan',
          'Relation Name': 'users',
          'Total Cost': 300,
          'Plan Rows': 10,
        },
      },
    ],
  },
];

// A Seq Scan over 250k orders rows: above block_seq_scan_over_rows -> DENY.
const seqScanBlockRows = [
  {
    'QUERY PLAN': [
      {
        Plan: {
          'Node Type': 'Seq Scan',
          'Relation Name': 'orders',
          'Total Cost': 4837,
          'Plan Rows': 250000,
        },
      },
    ],
  },
];

// An indexed plan in the soft zone: over soft_total_cost, within hard_total_cost.
const softZoneRows = [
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

interface QueryCall {
  text: string;
  values?: readonly unknown[];
  rowMode?: string;
}

interface PoolStub {
  pool: Pool;
  connectCalls: number;
  queries: QueryCall[];
  released: Array<Error | boolean | undefined>;
}

interface StubFailures {
  connect?: boolean;
  fetch?: boolean;
  close?: boolean;
  rollback?: boolean;
}

interface StubOptions {
  explainRows?: readonly unknown[];
  fetchRows?: readonly unknown[][];
  fetchFields?: ReadonlyArray<{ name: string; tableID: number; columnID: number }>;
  fail?: StubFailures;
}

function pgError(code: string, message: string): Error & { code: string } {
  return Object.assign(new Error(message), { code });
}

/**
 * A `Pool` whose single client records every query (normalized to text/values/
 * rowMode) and every release. `fail.*` injects the verified sandbox failure
 * modes: a runtime error at FETCH (22P02), the aborted-transaction CLOSE
 * failure (25P02), a failing ROLLBACK, or an unusable connection.
 */
function stubPool(options: StubOptions = {}): PoolStub {
  const state: PoolStub = {
    pool: undefined as unknown as Pool,
    connectCalls: 0,
    queries: [],
    released: [],
  };
  const client = {
    query: async (
      input: string | { text: string; values?: unknown[]; rowMode?: string },
    ): Promise<{ rows: readonly unknown[]; fields?: readonly unknown[] }> => {
      const call: QueryCall =
        typeof input === 'string'
          ? { text: input }
          : {
              text: input.text,
              ...(input.values !== undefined ? { values: input.values } : {}),
              ...(input.rowMode !== undefined ? { rowMode: input.rowMode } : {}),
            };
      state.queries.push(call);
      const text = call.text;
      if (text.startsWith('EXPLAIN')) {
        return { rows: options.explainRows ?? cheapAllowRows };
      }
      if (text.startsWith('FETCH')) {
        if (options.fail?.fetch === true) {
          throw pgError('22P02', 'invalid input syntax for type integer: "1_x"');
        }
        return {
          rows: options.fetchRows ?? [['1']],
          fields: options.fetchFields ?? [{ name: 'id', tableID: USERS_OID, columnID: 1 }],
        };
      }
      if (text === 'CLOSE qg_cursor' && options.fail?.close === true) {
        throw pgError(
          '25P02',
          'current transaction is aborted, commands ignored until end of transaction block',
        );
      }
      if (text === 'ROLLBACK' && options.fail?.rollback === true) {
        throw new Error('rollback failed');
      }
      return { rows: [] };
    },
    release: (error?: Error | boolean): void => {
      state.released.push(error);
    },
  };
  state.pool = {
    connect: async (): Promise<PoolClient> => {
      state.connectCalls += 1;
      if (options.fail?.connect === true) {
        throw new Error('connection refused');
      }
      return client as unknown as PoolClient;
    },
  } as unknown as Pool;
  return state;
}

function depsFor(
  stub: PoolStub,
  columns: ReadonlyMap<string, CatalogColumn> = new Map(),
): PipelineDeps {
  return { pool: stub.pool, policy, catalog: fakeCatalog(columns) };
}

function queryTexts(stub: PoolStub): string[] {
  return stub.queries.map((call) => call.text);
}

async function captureError(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error('expected the promise to reject');
}

describe('Phase 4a — query pipeline unit suite', () => {
  describe('runExplainPipeline', () => {
    it('denies DELETE without ever touching the pool', async () => {
      const stub = stubPool();
      const outcome = await runExplainPipeline('DELETE FROM users', depsFor(stub));
      expect(outcome.status).toBe('ast_denied');
      if (outcome.status !== 'ast_denied') {
        throw new Error('narrowing guard');
      }
      expect(outcome.rule).toBe('statement_not_allowed');
      expect(stub.connectCalls).toBe(0);
      expect(stub.queries).toHaveLength(0);
    });

    it('denies top-level EXPLAIN without ever touching the pool', async () => {
      const stub = stubPool();
      const outcome = await runExplainPipeline('EXPLAIN SELECT id FROM users', depsFor(stub));
      expect(outcome.status).toBe('ast_denied');
      if (outcome.status !== 'ast_denied') {
        throw new Error('narrowing guard');
      }
      expect(outcome.rule).toBe('statement_not_allowed');
      expect(stub.connectCalls).toBe(0);
    });

    it('forwards params to the EXPLAIN statement', async () => {
      const stub = stubPool();
      const outcome = await runExplainPipeline(
        'SELECT id FROM users WHERE id = $1',
        depsFor(stub),
        [1],
      );
      expect(outcome.status).toBe('ok');
      if (outcome.status !== 'ok') {
        throw new Error('narrowing guard');
      }
      expect(outcome.enforcedLimit).toBe(500);
      const explainCall = stub.queries.find((call) => call.text.startsWith('EXPLAIN'));
      expect(explainCall?.text).toBe('EXPLAIN (FORMAT JSON) SELECT id FROM users WHERE id = $1');
      expect(explainCall?.values).toEqual([1]);
    });

    it('maps a pool failure to preflight_error (explain) and error (execute)', async () => {
      const stub = stubPool({ fail: { connect: true } });
      vi.spyOn(logger, 'error').mockImplementation(() => undefined);
      const explainOutcome = await runExplainPipeline('SELECT 1', depsFor(stub));
      expect(explainOutcome.status).toBe('preflight_error');
      if (explainOutcome.status !== 'preflight_error') {
        throw new Error('narrowing guard');
      }
      expect(explainOutcome.code).toBe('db_error');
      expect(explainOutcome.message).toBe('EXPLAIN preflight failed (db_error)');

      const executeOutcome = await runExecutePipeline('SELECT 1', depsFor(stub));
      expect(executeOutcome.status).toBe('error');
      if (executeOutcome.status !== 'error') {
        throw new Error('narrowing guard');
      }
      expect(executeOutcome.code).toBe('db_error');
    });
  });

  describe('runExecutePipeline budget gating', () => {
    it('returns budget_denied for a Seq Scan over the block threshold, never declaring a cursor', async () => {
      const stub = stubPool({ explainRows: seqScanBlockRows });
      const outcome = await runExecutePipeline('SELECT * FROM orders', depsFor(stub));
      expect(outcome.status).toBe('budget_denied');
      const texts = queryTexts(stub);
      expect(texts).toContain('EXPLAIN (FORMAT JSON) SELECT * FROM orders');
      expect(texts.some((text) => text.startsWith('DECLARE'))).toBe(false);
      expect(texts.some((text) => text.startsWith('FETCH'))).toBe(false);
    });

    it('returns needs_confirmation in the soft zone, never declaring a cursor', async () => {
      const stub = stubPool({ explainRows: softZoneRows });
      const outcome = await runExecutePipeline('SELECT * FROM orders', depsFor(stub));
      expect(outcome.status).toBe('needs_confirmation');
      if (outcome.status !== 'needs_confirmation') {
        throw new Error('narrowing guard');
      }
      expect(outcome.enforcedLimit).toBe(500);
      const texts = queryTexts(stub);
      expect(texts.some((text) => text.startsWith('DECLARE'))).toBe(false);
      expect(texts.some((text) => text.startsWith('FETCH'))).toBe(false);
    });
  });

  describe('runExecutePipeline MRTR approval gating (Phase 5a)', () => {
    const SQL = 'SELECT * FROM orders';

    it('executes a grant matching this SQL fingerprint and row limit', async () => {
      const stub = stubPool({ explainRows: softZoneRows });
      const outcome = await runExecutePipeline(SQL, depsFor(stub, usersColumns()), undefined, {
        approved: { sqlSha256: computeSqlFingerprint(SQL), limit: 500 },
      });
      expect(outcome.status).toBe('complete');
      const texts = queryTexts(stub);
      expect(texts).toContain(`DECLARE qg_cursor NO SCROLL CURSOR FOR ${SQL}`);
      expect(texts.some((text) => text.startsWith('FETCH'))).toBe(true);
    });

    it('rejects a grant minted for different SQL (approval_invalid, no cursor)', async () => {
      const stub = stubPool({ explainRows: softZoneRows });
      vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      const outcome = await runExecutePipeline(SQL, depsFor(stub), undefined, {
        approved: { sqlSha256: computeSqlFingerprint('SELECT 1'), limit: 500 },
      });
      expect(outcome.status).toBe('approval_invalid');
      if (outcome.status !== 'approval_invalid') {
        throw new Error('narrowing guard');
      }
      expect(outcome.sqlFingerprint).toBe(computeSqlFingerprint(SQL));
      expect(outcome.reason).toContain('does not match');
      const texts = queryTexts(stub);
      expect(texts.some((text) => text.startsWith('DECLARE'))).toBe(false);
      expect(texts.some((text) => text.startsWith('FETCH'))).toBe(false);
    });

    it('rejects a grant minted for a different row limit (approval_invalid, no cursor)', async () => {
      const stub = stubPool({ explainRows: softZoneRows });
      vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      const outcome = await runExecutePipeline(SQL, depsFor(stub), undefined, {
        approved: { sqlSha256: computeSqlFingerprint(SQL), limit: 499 },
      });
      expect(outcome.status).toBe('approval_invalid');
      const texts = queryTexts(stub);
      expect(texts.some((text) => text.startsWith('DECLARE'))).toBe(false);
      expect(texts.some((text) => text.startsWith('FETCH'))).toBe(false);
    });

    it('never lets an approval override a hard DENY', async () => {
      const stub = stubPool({ explainRows: seqScanBlockRows });
      const outcome = await runExecutePipeline(SQL, depsFor(stub), undefined, {
        approved: { sqlSha256: computeSqlFingerprint(SQL), limit: 500 },
      });
      expect(outcome.status).toBe('budget_denied');
      const texts = queryTexts(stub);
      expect(texts.some((text) => text.startsWith('DECLARE'))).toBe(false);
      expect(texts.some((text) => text.startsWith('FETCH'))).toBe(false);
    });
  });

  describe('runExecutePipeline execution', () => {
    it('runs the cursor lifecycle, disambiguates duplicates, masks PII, and caps rows', async () => {
      const stub = stubPool({
        fetchRows: Array.from({ length: 501 }, (_, index) => [
          String(index),
          `user${index}@example.com`,
          String(index),
        ]),
        fetchFields: [
          { name: 'id', tableID: USERS_OID, columnID: 1 },
          { name: 'email', tableID: USERS_OID, columnID: 3 },
          { name: 'id', tableID: USERS_OID, columnID: 1 },
        ],
      });
      const outcome = await runExecutePipeline(
        'SELECT id, email, id FROM users',
        depsFor(stub, usersColumns()),
      );
      expect(outcome.status).toBe('complete');
      if (outcome.status !== 'complete') {
        throw new Error('narrowing guard');
      }

      expect(outcome.columns).toEqual(['id', 'email', 'id_2']);
      expect(outcome.rowCount).toBe(500);
      expect(outcome.truncated).toBe(true);
      expect(outcome.truncationReason).toBe('row_cap');
      expect(outcome.rows[0]).toEqual({ id: '0', email: 'u***@example.com', id_2: '0' });
      expect(outcome.maskedColumns).toEqual(['public.users.email']);

      const texts = queryTexts(stub);
      expect(texts).toContain(
        'DECLARE qg_cursor NO SCROLL CURSOR FOR SELECT id, email, id FROM users',
      );
      expect(texts).toContain('FETCH 501 FROM qg_cursor');
      expect(texts).toContain('CLOSE qg_cursor');
      const fetchCall = stub.queries.find((call) => call.text.startsWith('FETCH'));
      expect(fetchCall?.rowMode).toBe('array');
      expect(stub.released).toEqual([undefined, undefined]);
    });

    it('strips trailing semicolons before EXPLAIN and DECLARE', async () => {
      const stub = stubPool({
        fetchRows: [['1']],
        fetchFields: [{ name: 'id', tableID: USERS_OID, columnID: 1 }],
      });
      const outcome = await runExecutePipeline(
        'SELECT id FROM users;;',
        depsFor(stub, usersColumns()),
      );
      expect(outcome.status).toBe('complete');
      const texts = queryTexts(stub);
      expect(texts).toContain('EXPLAIN (FORMAT JSON) SELECT id FROM users');
      expect(texts).toContain('DECLARE qg_cursor NO SCROLL CURSOR FOR SELECT id FROM users');
      expect(texts.some((text) => text.includes(';'))).toBe(false);
    });

    it('converts a redactor panic into a structured error without leaking the value', async () => {
      const secret = 'argon2id$secret$do-not-leak';
      const stub = stubPool({
        fetchRows: [[secret]],
        fetchFields: [{ name: 'password_hash', tableID: USERS_OID, columnID: 7 }],
      });
      vi.spyOn(logger, 'error').mockImplementation(() => undefined);
      const outcome = await runExecutePipeline(
        'SELECT password_hash FROM users',
        depsFor(stub, usersColumns()),
      );
      expect(outcome.status).toBe('error');
      if (outcome.status !== 'error') {
        throw new Error('narrowing guard');
      }
      expect(outcome.code).toBe('hard_deny_value_present');
      expect(outcome.message).toBe('query blocked by hard-secret protection guard');
      expect(JSON.stringify(outcome)).not.toContain(secret);
    });

    it('cleans up when FETCH fails after DECLARE (22P02; aborted-transaction CLOSE tolerated)', async () => {
      const stub = stubPool({ fail: { fetch: true, close: true } });
      vi.spyOn(logger, 'error').mockImplementation(() => undefined);
      vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      const outcome = await runExecutePipeline('SELECT id FROM users', depsFor(stub));
      expect(outcome.status).toBe('error');
      if (outcome.status !== 'error') {
        throw new Error('narrowing guard');
      }
      expect(outcome.code).toBe('22P02');
      expect(outcome.message).toBe('database error (22P02) during execution');

      const texts = queryTexts(stub);
      const fetchIndex = texts.indexOf('FETCH 501 FROM qg_cursor');
      expect(fetchIndex).toBeGreaterThanOrEqual(0);
      const postFetch = texts.slice(fetchIndex + 1);
      expect(postFetch).toContain('CLOSE qg_cursor');
      expect(postFetch).toContain('ROLLBACK');
      expect(postFetch.indexOf('CLOSE qg_cursor')).toBeLessThan(postFetch.indexOf('ROLLBACK'));
      // Preflight client released cleanly; the executor client too (ROLLBACK succeeded).
      expect(stub.released).toEqual([undefined, undefined]);
    });

    it('destroys the connection when ROLLBACK also fails after a FETCH error', async () => {
      const stub = stubPool({ fail: { fetch: true, rollback: true } });
      vi.spyOn(logger, 'error').mockImplementation(() => undefined);
      vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      const outcome = await runExecutePipeline('SELECT id FROM users', depsFor(stub));
      expect(outcome.status).toBe('error');
      expect(stub.released).toHaveLength(2);
      expect(stub.released[1]).toBeInstanceOf(Error);
    });
  });

  describe('executeReadOnlyQuery', () => {
    it('validates limit and statement_timeout before touching the pool', async () => {
      const stub = stubPool();
      const badLimit = await captureError(
        executeReadOnlyQuery(stub.pool, 'SELECT 1', {
          limit: -1,
          statementTimeoutMs: 3000,
          sqlFingerprint: 'fp',
        }),
      );
      expect(badLimit).toBeInstanceOf(QueryExecutionError);
      if (badLimit instanceof QueryExecutionError) {
        expect(badLimit.code).toBe('invalid_options');
      }
      const badTimeout = await captureError(
        executeReadOnlyQuery(stub.pool, 'SELECT 1', {
          limit: 10,
          statementTimeoutMs: 0,
          sqlFingerprint: 'fp',
        }),
      );
      expect(badTimeout).toBeInstanceOf(QueryExecutionError);
      if (badTimeout instanceof QueryExecutionError) {
        expect(badTimeout.code).toBe('invalid_options');
      }
      expect(stub.connectCalls).toBe(0);
    });

    it('forwards params, fetches limit + 1, and reports rowCapHit', async () => {
      const stub = stubPool({
        fetchRows: [['1'], ['2'], ['3']],
        fetchFields: [{ name: 'id', tableID: USERS_OID, columnID: 1 }],
      });
      const result = await executeReadOnlyQuery(stub.pool, 'SELECT id FROM users WHERE id = $1', {
        limit: 2,
        statementTimeoutMs: 3000,
        params: [1],
        sqlFingerprint: 'fp',
      });
      expect(result.rowCapHit).toBe(true);
      expect(result.rows).toHaveLength(2);
      expect(result.fields).toEqual([{ name: 'id', tableID: USERS_OID, columnID: 1 }]);
      const declare = stub.queries.find((call) => call.text.startsWith('DECLARE'));
      expect(declare?.text).toBe(
        'DECLARE qg_cursor NO SCROLL CURSOR FOR SELECT id FROM users WHERE id = $1',
      );
      expect(declare?.values).toEqual([1]);
      const fetchCall = stub.queries.find((call) => call.text.startsWith('FETCH'));
      expect(fetchCall?.text).toBe('FETCH 3 FROM qg_cursor');
      expect(stub.released).toEqual([undefined]);
    });
  });
});
