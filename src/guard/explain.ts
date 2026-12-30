import { createHash } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import type { CatalogTable } from '../db/catalog.js';
import { logger } from '../observability/logger.js';
import {
  type BudgetMetrics,
  type BudgetVerdict,
  evaluateBudgetVerdict,
  type Policy,
} from '../policy/schema.js';

/**
 * EXPLAIN cost preflight (PLAN.md Phase 3a).
 *
 * The preflight consumes an already AST-validated `SELECT` (the pipeline
 * runs the firewall first) and executes `EXPLAIN (FORMAT JSON) <sql>` on a
 * dedicated connection inside `BEGIN READ ONLY` with
 * `SET LOCAL statement_timeout` from the policy limits. It then parses the
 * plan tree, computes the budget metrics, and evaluates the policy's
 * verdict matrix. Index hints compare filtered columns of Seq Scans
 * against the catalog.
 */

/** Machine-readable failure codes for {@link PreflightError}. */
export type PreflightErrorCode =
  'policy_missing' | 'db_error' | 'missing_plan_rows' | 'unparseable_plan' | 'missing_root_metrics';

/** Typed error for every preflight failure; the cause is preserved. */
export class PreflightError extends Error {
  readonly code: PreflightErrorCode;

  constructor(code: PreflightErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'PreflightError';
    this.code = code;
  }
}

/**
 * A parsed EXPLAIN plan node. Postgres renders node fields with spaces
 * ("Node Type", "Total Cost", "Plan Rows"); children live in "Plans".
 */
export interface PlanNode {
  nodeType: string;
  totalCost: number;
  planRows: number;
  relationName?: string;
  alias?: string;
  indexName?: string;
  filter?: string;
  children: readonly PlanNode[];
}

/** A Seq Scan anywhere in the plan tree (for metrics and index hints). */
export interface SeqScanNode {
  relationName: string;
  alias?: string;
  filter?: string;
  planRows: number;
}

/** A filtered column of a Seq Scan that no index covers. */
export interface IndexHint {
  schema: string;
  table: string;
  column: string;
  reason: 'missing index on filtered column';
}

/** Narrow catalog surface used for index hints. */
export interface CatalogTableLookup {
  getTable: (schema: string, table: string) => Promise<CatalogTable | undefined>;
}

/** Dependencies for {@link runExplainPreflight}. */
export interface PreflightDeps {
  pool: Pool;
  policy?: Policy;
  /**
   * Only the `getTable` surface is needed (for index hints); a full `Catalog`
   * is structurally compatible, so callers may pass one.
   */
  catalog?: CatalogTableLookup;
  /** Optional bind parameters ($1, $2, ...) for parameterized SELECTs. */
  params?: readonly unknown[];
}

/** Result of the preflight: metrics, verdict, and supporting facts. */
export interface ExplainPreflightResult {
  metrics: BudgetMetrics;
  verdict: BudgetVerdict;
  seqScans: readonly SeqScanNode[];
  hints: readonly IndexHint[];
  nodeCount: number;
  sqlFingerprint: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readString(source: Record<string, unknown>, key: string): string | undefined {
  const value = source[key];
  return typeof value === 'string' ? value : undefined;
}

function readFiniteNumber(source: Record<string, unknown>, key: string): number | undefined {
  const value = source[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

/** SHA-256 fingerprint of the SQL; never log the SQL itself. */
export function computeSqlFingerprint(sql: string): string {
  return createHash('sha256').update(sql, 'utf8').digest('hex');
}

function parsePlanNode(raw: unknown, isRoot: boolean): PlanNode {
  if (!isRecord(raw)) {
    throw new PreflightError('unparseable_plan', 'plan node must be an object');
  }
  const nodeType = readString(raw, 'Node Type');
  if (nodeType === undefined) {
    throw new PreflightError('unparseable_plan', 'plan node is missing "Node Type"');
  }
  const totalCost = readFiniteNumber(raw, 'Total Cost');
  const planRows = readFiniteNumber(raw, 'Plan Rows');
  if (totalCost === undefined || planRows === undefined) {
    if (isRoot) {
      throw new PreflightError(
        'missing_root_metrics',
        'root plan node is missing Total Cost/Plan Rows',
      );
    }
    throw new PreflightError('unparseable_plan', 'plan node is missing Total Cost/Plan Rows');
  }

  const rawChildren = raw.Plans;
  if (rawChildren !== undefined && !Array.isArray(rawChildren)) {
    throw new PreflightError('unparseable_plan', '"Plans" must be an array');
  }
  const children: PlanNode[] = [];
  if (Array.isArray(rawChildren)) {
    for (const child of rawChildren) {
      children.push(parsePlanNode(child, false));
    }
  }

  const node: PlanNode = { nodeType, totalCost, planRows, children };
  const relationName = readString(raw, 'Relation Name');
  if (relationName !== undefined) {
    node.relationName = relationName;
  }
  const alias = readString(raw, 'Alias');
  if (alias !== undefined) {
    node.alias = alias;
  }
  const indexName = readString(raw, 'Index Name');
  if (indexName !== undefined) {
    node.indexName = indexName;
  }
  const filter = readString(raw, 'Filter');
  if (filter !== undefined) {
    node.filter = filter;
  }
  return node;
}

/**
 * Parses the rows of an `EXPLAIN (FORMAT JSON)` result into plan nodes.
 * Fails loudly on any structural deviation.
 */
export function parseExplainPlan(rows: readonly unknown[]): readonly PlanNode[] {
  if (rows.length === 0) {
    throw new PreflightError('missing_plan_rows', 'EXPLAIN result has no rows');
  }
  const row = rows[0];
  if (!isRecord(row) || !Array.isArray(row['QUERY PLAN'])) {
    throw new PreflightError(
      'unparseable_plan',
      'EXPLAIN result row must contain a "QUERY PLAN" array',
    );
  }
  const entries: unknown[] = row['QUERY PLAN'];
  const nodes: PlanNode[] = [];
  for (const entry of entries) {
    if (!isRecord(entry) || !isRecord(entry.Plan)) {
      throw new PreflightError('unparseable_plan', 'QUERY PLAN entries must wrap a Plan object');
    }
    nodes.push(parsePlanNode(entry.Plan, true));
  }
  if (nodes.length === 0) {
    throw new PreflightError('missing_plan_rows', 'EXPLAIN result has no plan nodes');
  }
  return nodes;
}

/** Collects every Seq Scan node in the plan tree, in document order. */
export function collectSeqScans(nodes: readonly PlanNode[]): readonly SeqScanNode[] {
  const result: SeqScanNode[] = [];
  const walk = (node: PlanNode): void => {
    if (node.nodeType === 'Seq Scan') {
      const seqScan: SeqScanNode = {
        relationName: node.relationName ?? '',
        planRows: node.planRows,
      };
      if (node.alias !== undefined) {
        seqScan.alias = node.alias;
      }
      if (node.filter !== undefined) {
        seqScan.filter = node.filter;
      }
      result.push(seqScan);
    }
    for (const child of node.children) {
      walk(child);
    }
  };
  for (const node of nodes) {
    walk(node);
  }
  return result;
}

/** Computes the budget metrics from the root node and the Seq Scan nodes. */
export function computeBudgetMetrics(
  root: PlanNode,
  seqScans: readonly SeqScanNode[],
): BudgetMetrics {
  let seqScanRows = 0;
  for (const seqScan of seqScans) {
    if (seqScan.planRows > seqScanRows) {
      seqScanRows = seqScan.planRows;
    }
  }
  return { totalCost: root.totalCost, rows: root.planRows, seqScanRows };
}

function countNodes(nodes: readonly PlanNode[]): number {
  let count = 0;
  for (const node of nodes) {
    count += 1 + countNodes(node.children);
  }
  return count;
}

/** SQL reserved words that are never column names in a filter position. */
const FILTER_SQL_KEYWORDS = new Set([
  'AND',
  'OR',
  'NOT',
  'NULL',
  'TRUE',
  'FALSE',
  'IS',
  'IN',
  'BETWEEN',
  'LIKE',
  'ILIKE',
  'SIMILAR',
  'ANY',
  'ALL',
  'SOME',
  'CASE',
  'WHEN',
  'THEN',
  'ELSE',
  'END',
  'CAST',
  'SELECT',
  'FROM',
  'WHERE',
  'GROUP',
  'BY',
  'ORDER',
  'HAVING',
  'LIMIT',
  'OFFSET',
  'AS',
  'ASC',
  'DESC',
  'DISTINCT',
  'UNION',
  'EXCEPT',
  'INTERSECT',
  'JOIN',
  'ON',
  'USING',
  'WITH',
  'LATERAL',
]);

/**
 * Extracts candidate filtered column names from a Postgres-rendered Filter
 * string (e.g. `(status = 'pending'::text)`). Heuristic: string literals,
 * quoted identifiers, and type casts are stripped first so values (e.g.
 * `actor <> 'foo = bar'::text`) are never mistaken for columns, then every
 * `col <comparison>`, `col IN (…)`, and `col = ANY (…)` occurrence is
 * collected. Complex expressions are not decomposed further (documented
 * limitation, PLAN Phase 3a decision 4).
 */
function extractFilterColumns(filter: string): readonly string[] {
  const sanitized = filter
    .replace(/'(?:''|[^'])*'/g, '')
    .replace(/"(?:[^"]*)"/g, '')
    .replace(/::\s*[A-Za-z_][A-Za-z0-9_]*/g, '');

  const columns = new Set<string>();
  const patterns: RegExp[] = [
    /([A-Za-z_][A-Za-z0-9_]*)\s*(?:>=|<=|<>|!=|=|>|<)\s*/g,
    /([A-Za-z_][A-Za-z0-9_]*)\s+IN\s*\(/g,
    /([A-Za-z_][A-Za-z0-9_]*)\s*=\s*ANY\s*\(/g,
  ];
  for (const pattern of patterns) {
    let match = pattern.exec(sanitized);
    while (match !== null) {
      const column = match[1];
      if (column !== undefined && !FILTER_SQL_KEYWORDS.has(column.toUpperCase())) {
        columns.add(column);
      }
      match = pattern.exec(sanitized);
    }
  }
  return [...columns];
}

async function resolveTable(
  lookup: CatalogTableLookup,
  schemas: readonly string[],
  relationName: string,
): Promise<CatalogTable | undefined> {
  for (const schema of schemas) {
    const table = await lookup.getTable(schema, relationName);
    if (table !== undefined) {
      return table;
    }
  }
  return undefined;
}

/**
 * Index hints: for each Seq Scan with a Filter, columns that are filtered
 * but not covered by any index of the referenced table.
 */
export async function collectIndexHints(
  seqScans: readonly SeqScanNode[],
  lookup: CatalogTableLookup,
  schemas: readonly string[],
): Promise<readonly IndexHint[]> {
  const hints: IndexHint[] = [];
  const seen = new Set<string>();
  for (const seqScan of seqScans) {
    if (seqScan.filter === undefined) {
      continue;
    }
    const columns = extractFilterColumns(seqScan.filter);
    if (columns.length === 0) {
      continue;
    }
    const table = await resolveTable(lookup, schemas, seqScan.relationName);
    if (table === undefined) {
      // Unknown relation: skip rather than fail the whole preflight.
      continue;
    }
    for (const column of columns) {
      if (table.indexes.some((index) => index.columns.includes(column))) {
        continue;
      }
      const key = `${table.schema}.${table.table}.${column}`;
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      hints.push({
        schema: table.schema,
        table: table.table,
        column,
        reason: 'missing index on filtered column',
      });
    }
  }
  return hints;
}

/**
 * Runs the EXPLAIN cost preflight for an already-validated SELECT.
 *
 * The query must not itself be an EXPLAIN statement; the AST layer owns
 * the EXPLAIN wrapping for the `explain_query` tool (Phase 4).
 */
export async function runExplainPreflight(
  sql: string,
  deps: PreflightDeps,
): Promise<ExplainPreflightResult> {
  if (deps.policy === undefined) {
    throw new PreflightError('policy_missing', 'explain preflight requires a guard policy');
  }
  const sqlFingerprint = computeSqlFingerprint(sql);
  let client: PoolClient | undefined;
  try {
    client = await deps.pool.connect();
    await client.query('BEGIN READ ONLY');
    await client.query(`SET LOCAL statement_timeout = ${deps.policy.limits.statement_timeout_ms}`);
    // Defensive normalization only: trailing `;`/whitespace never changes
    // semantics, and nothing is appended after cleanSql, so even a trailing
    // `--` line comment is safe (verified for both query protocols).
    const cleanSql = sql.replace(/[\s;]+$/, '');
    const explainSql = `EXPLAIN (FORMAT JSON) ${cleanSql}`;
    const result =
      deps.params !== undefined && deps.params.length > 0
        ? await client.query({ text: explainSql, values: [...deps.params] })
        : await client.query(explainSql);
    const nodes = parseExplainPlan(result.rows);
    const root = nodes[0];
    if (root === undefined) {
      throw new PreflightError('missing_plan_rows', 'EXPLAIN result has no plan nodes');
    }
    const seqScans = collectSeqScans(nodes);
    const metrics = computeBudgetMetrics(root, seqScans);
    const verdict = evaluateBudgetVerdict(metrics, deps.policy);
    let hints: readonly IndexHint[] = [];
    if (deps.catalog !== undefined) {
      hints = await collectIndexHints(seqScans, deps.catalog, deps.policy.schemas.allowed);
    }
    return {
      metrics,
      verdict,
      seqScans,
      hints,
      nodeCount: countNodes(nodes),
      sqlFingerprint,
    };
  } catch (error) {
    if (error instanceof PreflightError) {
      throw error;
    }
    logger.error({ err: error, code: 'db_error', sqlFingerprint }, 'explain preflight failed');
    throw new PreflightError('db_error', `EXPLAIN preflight failed for ${sqlFingerprint}`, {
      cause: error,
    });
  } finally {
    if (client !== undefined) {
      try {
        // End the read-only transaction explicitly; without this the connection
        // returns to the pool with an open transaction (idle_in_transaction_
        // session_timeout would eventually kill it, but not before it holds a
        // snapshot). A failed ROLLBACK leaves the connection in an unknown
        // state, so destroy it rather than release a dirty client.
        await client.query('ROLLBACK');
        client.release();
      } catch (rollbackError) {
        const releaseError =
          rollbackError instanceof Error ? rollbackError : new Error(String(rollbackError));
        logger.error(
          { err: releaseError, code: 'db_error', sqlFingerprint },
          'explain preflight rollback failed; destroying connection',
        );
        client.release(releaseError);
      }
    }
  }
}
