import type { Pool, PoolClient } from 'pg';
import { logger } from '../observability/logger.js';

/**
 * Read-only cursor executor (`PLAN.md` Phase 4).
 *
 * Enforces the row limit via a native PostgreSQL `NO SCROLL` cursor:
 *   BEGIN READ ONLY
 *   SET LOCAL statement_timeout = <ms>
 *   DECLARE qg_cursor NO SCROLL CURSOR FOR <sql>
 *   FETCH <limit + 1> FROM qg_cursor
 *   CLOSE qg_cursor
 *   ROLLBACK
 *
 * Never wraps or rewrites the user SQL. Uses `rowMode: 'array'` so duplicate
 * column names are disambiguated deterministically while preserving Postgres
 * `(tableID, columnID)` OIDs for the redactor.
 */

export interface ExecutedField {
  name: string;
  tableID: number;
  columnID: number;
}

export type ExecutedRow = Record<string, unknown>;

export interface ExecuteReadOnlyOptions {
  /** Enforced row cap from the AST firewall (must be >= 0). */
  limit: number;
  /** Statement timeout in milliseconds from the guard policy (must be > 0). */
  statementTimeoutMs: number;
  /** Optional bind parameters ($1, $2, ...) for parameterized SELECTs. */
  params?: readonly unknown[];
  /** SHA-256 fingerprint for structured logs (never pass raw SQL). */
  sqlFingerprint: string;
}

export interface ExecuteReadOnlyResult {
  fields: ExecutedField[];
  rows: ExecutedRow[];
  /** True when the cursor returned `limit + 1` rows (truncated to `limit`). */
  rowCapHit: boolean;
  executionMs: number;
}

export type QueryExecutionErrorCode = 'invalid_options' | 'db_error';

export class QueryExecutionError extends Error {
  readonly code: QueryExecutionErrorCode;
  readonly pgCode?: string;

  constructor(
    code: QueryExecutionErrorCode,
    message: string,
    options?: ErrorOptions & { pgCode?: string },
  ) {
    super(message, options);
    this.name = 'QueryExecutionError';
    this.code = code;
    if (options?.pgCode !== undefined) {
      this.pgCode = options.pgCode;
    }
  }
}

interface RawField {
  name: string;
  tableID: number;
  columnID: number;
}

function disambiguateFields(rawFields: readonly RawField[]): ExecutedField[] {
  const usedNames = new Set<string>();
  return rawFields.map((field) => {
    let candidate = field.name;
    let suffix = 2;
    while (usedNames.has(candidate)) {
      candidate = `${field.name}_${suffix}`;
      suffix += 1;
    }
    usedNames.add(candidate);
    return {
      name: candidate,
      tableID: field.tableID,
      columnID: field.columnID,
    };
  });
}

function arrayRowsToObjects(
  fields: readonly ExecutedField[],
  rawRows: readonly unknown[][],
): ExecutedRow[] {
  return rawRows.map((values) => {
    const row: ExecutedRow = {};
    for (let i = 0; i < fields.length; i++) {
      const field = fields[i];
      if (field === undefined) {
        continue;
      }
      Object.defineProperty(row, field.name, {
        value: values[i],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return row;
  });
}

function readPgCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const code = (error as { code: unknown }).code;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}

/**
 * Executes an already AST-validated, EXPLAIN-approved SELECT inside a
 * read-only transaction with a hard cursor row cap.
 */
export async function executeReadOnlyQuery(
  pool: Pool,
  sql: string,
  options: ExecuteReadOnlyOptions,
): Promise<ExecuteReadOnlyResult> {
  if (!Number.isInteger(options.limit) || options.limit < 0) {
    throw new QueryExecutionError('invalid_options', 'limit must be a non-negative integer');
  }
  if (!Number.isInteger(options.statementTimeoutMs) || options.statementTimeoutMs <= 0) {
    throw new QueryExecutionError(
      'invalid_options',
      'statementTimeoutMs must be a positive integer',
    );
  }

  const startedAt = performance.now();
  // Defensive normalization only: trailing `;`/whitespace never changes
  // semantics, and nothing is appended after cleanSql, so even a trailing
  // `--` line comment is safe (verified against the sandbox for both simple
  // and extended protocol).
  const cleanSql = sql.replace(/[\s;]+$/, '');
  const fetchCount = options.limit + 1;
  const cursorSql = `DECLARE qg_cursor NO SCROLL CURSOR FOR ${cleanSql}`;

  let client: PoolClient | undefined;
  let inTransaction = false;
  let cursorOpen = false;
  let releaseWithError: Error | undefined;

  try {
    client = await pool.connect();
    await client.query('BEGIN READ ONLY');
    inTransaction = true;
    await client.query(`SET LOCAL statement_timeout = ${options.statementTimeoutMs}`);

    if (options.params !== undefined && options.params.length > 0) {
      await client.query({ text: cursorSql, values: [...options.params] });
    } else {
      await client.query(cursorSql);
    }
    cursorOpen = true;

    const result = await client.query<unknown[]>({
      text: `FETCH ${fetchCount} FROM qg_cursor`,
      rowMode: 'array',
    });

    const rowCapHit = result.rows.length > options.limit;
    const boundedRawRows = rowCapHit ? result.rows.slice(0, options.limit) : result.rows;
    const fields = disambiguateFields(result.fields);
    const rows = arrayRowsToObjects(fields, boundedRawRows);
    const executionMs = Math.round((performance.now() - startedAt) * 100) / 100;

    return { fields, rows, rowCapHit, executionMs };
  } catch (error) {
    if (error instanceof QueryExecutionError) {
      throw error;
    }
    const pgCode = readPgCode(error);
    logger.error(
      { err: error, code: 'db_error', pgCode, sqlFingerprint: options.sqlFingerprint },
      'read-only cursor execution failed',
    );
    const errOpts: ErrorOptions & { pgCode?: string } = { cause: error };
    if (pgCode !== undefined) {
      errOpts.pgCode = pgCode;
    }
    throw new QueryExecutionError(
      'db_error',
      `query execution failed for ${options.sqlFingerprint}`,
      errOpts,
    );
  } finally {
    if (client !== undefined) {
      if (cursorOpen && inTransaction) {
        try {
          await client.query('CLOSE qg_cursor');
        } catch (closeError) {
          // A runtime error inside the portal aborts the transaction, so CLOSE
          // itself fails with 25P02 — verified. Tolerate it; ROLLBACK still
          // cleans up and the client is still released below.
          logger.warn(
            { err: closeError, sqlFingerprint: options.sqlFingerprint },
            'CLOSE cursor failed',
          );
        }
      }
      if (inTransaction) {
        try {
          await client.query('ROLLBACK');
        } catch (rollbackError) {
          logger.warn(
            { err: rollbackError, sqlFingerprint: options.sqlFingerprint },
            'ROLLBACK failed after query execution',
          );
          releaseWithError =
            rollbackError instanceof Error ? rollbackError : new Error(String(rollbackError));
        }
      }
      client.release(releaseWithError);
    }
  }
}
