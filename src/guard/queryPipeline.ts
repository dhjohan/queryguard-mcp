import type { Pool } from 'pg';
import type { Catalog } from '../db/catalog.js';
import { executeReadOnlyQuery, QueryExecutionError } from '../db/executor.js';
import { logger } from '../observability/logger.js';
import { type FirewallRule, validateQuery } from '../policy/astFirewall.js';
import type { BudgetMetrics, Policy } from '../policy/schema.js';
import {
  computeSqlFingerprint,
  type IndexHint,
  PreflightError,
  runExplainPreflight,
  type SeqScanNode,
} from './explain.js';
import { RedactorPanicError, redactResult } from './redactor.js';

/**
 * Defense-in-depth query pipeline (`ARCHITECTURE.md` §4).
 *
 * `src/mcp/` delegates `explain_query` and `execute_query` here so the
 * protocol layer never touches SQL parsing, `pg`, or redaction directly.
 */

export type QueryScalarParam = string | number | boolean | null;

export interface PipelineDeps {
  pool: Pool;
  policy: Policy;
  catalog: Catalog;
}

export interface ExplainSummary {
  verdict: 'ALLOW' | 'NEEDS_CONFIRMATION' | 'DENY';
  metrics: BudgetMetrics;
  seqScans: readonly SeqScanNode[];
  hints: readonly IndexHint[];
  nodeCount: number;
}

/**
 * Verified MRTR approval grant echoed by the client (plain data — the guard
 * layer never imports SDK types). Produced by the MCP layer from a state the
 * `ServerOptions.requestState.verify` hook already HMAC-verified.
 */
export interface ApprovalGrant {
  /** SHA-256 of the exact SQL the approval was minted for. */
  sqlSha256: string;
  /** Enforced row limit the approval was minted with. */
  limit: number;
}

export interface ExecutePipelineOptions {
  /** Present only when the client echoed a verified, HMAC-valid state. */
  approved?: ApprovalGrant;
}

export type ExplainPipelineOutcome =
  | {
      status: 'ok';
      sqlFingerprint: string;
      tables: readonly string[];
      enforcedLimit: number;
      explain: ExplainSummary;
    }
  | {
      status: 'ast_denied';
      sqlFingerprint: string;
      rule: FirewallRule;
      reason: string;
      tables: readonly string[];
    }
  | {
      status: 'preflight_error';
      sqlFingerprint: string;
      code: PreflightError['code'];
      message: string;
      tables: readonly string[];
    };

export type ExecutePipelineOutcome =
  | {
      status: 'complete';
      sqlFingerprint: string;
      columns: readonly string[];
      rows: readonly Record<string, unknown>[];
      rowCount: number;
      truncated: boolean;
      truncationReason?: 'row_cap' | 'byte_cap';
      maskedColumns: readonly string[];
      explainSummary: ExplainSummary;
      executionMs: number;
      tables: readonly string[];
    }
  | {
      status: 'ast_denied';
      sqlFingerprint: string;
      rule: FirewallRule;
      reason: string;
      tables: readonly string[];
    }
  | {
      status: 'budget_denied';
      sqlFingerprint: string;
      explainSummary: ExplainSummary;
      suggestion: string;
      tables: readonly string[];
    }
  | {
      status: 'needs_confirmation';
      sqlFingerprint: string;
      enforcedLimit: number;
      explainSummary: ExplainSummary;
      suggestion: string;
      tables: readonly string[];
    }
  | {
      status: 'approval_invalid';
      sqlFingerprint: string;
      reason: string;
      tables: readonly string[];
    }
  | {
      status: 'error';
      sqlFingerprint: string;
      code: string;
      message: string;
      tables: readonly string[];
    };

function buildPreflightErrorMessage(error: PreflightError): string {
  const cause = error.cause;
  if (
    cause instanceof Error &&
    'code' in cause &&
    typeof (cause as { code: unknown }).code === 'string'
  ) {
    const pgCode = (cause as { code: string }).code;
    if (pgCode === '42501') {
      return 'permission denied by database role policy';
    }
    if (pgCode === '57014') {
      return 'query planning exceeded statement_timeout';
    }
    if (pgCode === '42P01') {
      return 'referenced table does not exist';
    }
    if (pgCode === '42703') {
      return 'referenced column does not exist';
    }
    if (pgCode === '42P02') {
      return 'missing bind parameter for placeholder';
    }
    return `database error (${pgCode}) during EXPLAIN preflight`;
  }
  return `EXPLAIN preflight failed (${error.code})`;
}

function buildExecutionErrorMessage(error: QueryExecutionError): string {
  if (error.pgCode === '42501') {
    return 'permission denied by database role policy';
  }
  if (error.pgCode === '57014') {
    return 'query execution exceeded statement_timeout';
  }
  if (error.pgCode === '42P01') {
    return 'referenced table does not exist';
  }
  if (error.pgCode === '42703') {
    return 'referenced column does not exist';
  }
  if (error.pgCode === '42P02') {
    return 'missing bind parameter for placeholder';
  }
  return error.pgCode !== undefined
    ? `database error (${error.pgCode}) during execution`
    : 'query execution failed';
}

/**
 * Validates and runs `EXPLAIN (FORMAT JSON)` for a plain SELECT query.
 * Rejects top-level `EXPLAIN` statements.
 */
export async function runExplainPipeline(
  sql: string,
  deps: PipelineDeps,
  params?: readonly QueryScalarParam[],
): Promise<ExplainPipelineOutcome> {
  const sqlFingerprint = computeSqlFingerprint(sql);
  const ast = await validateQuery(sql, deps.policy, { allowExplain: false });
  if (ast.verdict === 'deny') {
    logger.info(
      { sqlFingerprint, rule: ast.rule, tables: ast.tables, outcome: 'ast_denied' },
      'explain_query blocked by AST firewall',
    );
    return {
      status: 'ast_denied',
      sqlFingerprint,
      rule: ast.rule ?? 'malformed_ast',
      reason: ast.reason ?? 'query rejected by AST firewall',
      tables: ast.tables,
    };
  }

  try {
    const preflightDeps: Parameters<typeof runExplainPreflight>[1] = {
      pool: deps.pool,
      policy: deps.policy,
      catalog: deps.catalog,
    };
    if (params !== undefined && params.length > 0) {
      preflightDeps.params = params;
    }
    const preflight = await runExplainPreflight(sql, preflightDeps);
    return {
      status: 'ok',
      sqlFingerprint: preflight.sqlFingerprint,
      tables: ast.tables,
      enforcedLimit: ast.limit,
      explain: {
        verdict: preflight.verdict,
        metrics: preflight.metrics,
        seqScans: preflight.seqScans,
        hints: preflight.hints,
        nodeCount: preflight.nodeCount,
      },
    };
  } catch (error) {
    if (error instanceof PreflightError) {
      return {
        status: 'preflight_error',
        sqlFingerprint,
        code: error.code,
        message: buildPreflightErrorMessage(error),
        tables: ast.tables,
      };
    }
    throw error;
  }
}

/**
 * Full `execute_query` pipeline:
 *   AST firewall -> EXPLAIN cost preflight -> read-only cursor fetch -> OID redactor.
 *
 * A `NEEDS_CONFIRMATION` verdict is consumed by a verified MRTR approval grant
 * (`PLAN.md` Phase 5): when `options.approved` matches this exact SQL
 * fingerprint and enforced row limit, execution proceeds; otherwise the
 * outcome is the structured refusal (or `approval_invalid` when a presented
 * grant does not match). An approval never overrides a hard DENY.
 */
export async function runExecutePipeline(
  sql: string,
  deps: PipelineDeps,
  params?: readonly QueryScalarParam[],
  options?: ExecutePipelineOptions,
): Promise<ExecutePipelineOutcome> {
  const explainOutcome = await runExplainPipeline(sql, deps, params);
  if (explainOutcome.status === 'ast_denied') {
    return explainOutcome;
  }
  if (explainOutcome.status === 'preflight_error') {
    return {
      status: 'error',
      sqlFingerprint: explainOutcome.sqlFingerprint,
      code: explainOutcome.code,
      message: explainOutcome.message,
      tables: explainOutcome.tables,
    };
  }

  const { explain, sqlFingerprint, enforcedLimit } = explainOutcome;

  if (explain.verdict === 'DENY') {
    logger.info(
      { sqlFingerprint, metrics: explain.metrics, outcome: 'budget_denied' },
      'execute_query blocked by cost budget',
    );
    return {
      status: 'budget_denied',
      sqlFingerprint,
      explainSummary: explain,
      suggestion:
        'Query exceeds hard cost or Seq Scan budgets. Add indexed filters or narrow the query, then verify with explain_query.',
      tables: explainOutcome.tables,
    };
  }

  if (explain.verdict === 'NEEDS_CONFIRMATION') {
    const approved = options?.approved;
    if (approved !== undefined) {
      if (approved.sqlSha256 !== sqlFingerprint || approved.limit !== enforcedLimit) {
        logger.warn(
          { sqlFingerprint, outcome: 'approval_invalid' },
          'execute_query approval grant does not match this request',
        );
        return {
          status: 'approval_invalid',
          sqlFingerprint,
          reason: 'approval grant does not match this query or row limit',
          tables: explainOutcome.tables,
        };
      }
      logger.info(
        { sqlFingerprint, limit: enforcedLimit, outcome: 'mrtr_approved' },
        'execute_query approved via verified requestState',
      );
      // The approval replaces the refusal — fall through to execution.
    } else {
      logger.info(
        { sqlFingerprint, metrics: explain.metrics, outcome: 'needs_confirmation' },
        'execute_query requires confirmation (no verified approval presented)',
      );
      return {
        status: 'needs_confirmation',
        sqlFingerprint,
        enforcedLimit,
        explainSummary: explain,
        suggestion:
          'Query exceeds soft cost budgets and requires confirmation. Narrow the query with indexed filters, inspect the plan with explain_query, or retry with an approved requestState.',
        tables: explainOutcome.tables,
      };
    }
  }

  try {
    const execOptions: Parameters<typeof executeReadOnlyQuery>[2] = {
      limit: enforcedLimit,
      statementTimeoutMs: deps.policy.limits.statement_timeout_ms,
      sqlFingerprint,
    };
    if (params !== undefined && params.length > 0) {
      execOptions.params = params;
    }
    const executed = await executeReadOnlyQuery(deps.pool, sql, execOptions);
    const redacted = await redactResult(
      { fields: executed.fields, rows: executed.rows },
      { policy: deps.policy, catalog: deps.catalog },
    );

    const truncated = redacted.truncated || executed.rowCapHit;
    const truncationReason =
      redacted.truncation_reason ?? (executed.rowCapHit ? 'row_cap' : undefined);

    const result: ExecutePipelineOutcome = {
      status: 'complete',
      sqlFingerprint,
      columns: executed.fields.map((field) => field.name),
      rows: redacted.rows,
      rowCount: redacted.rows.length,
      truncated,
      maskedColumns: redacted.maskedColumns,
      explainSummary: explain,
      executionMs: executed.executionMs,
      tables: explainOutcome.tables,
    };
    if (truncationReason !== undefined) {
      result.truncationReason = truncationReason;
    }

    logger.info(
      {
        sqlFingerprint,
        tables: explainOutcome.tables,
        rowCount: result.rowCount,
        truncated: result.truncated,
        maskedColumns: result.maskedColumns,
        executionMs: result.executionMs,
        outcome: 'complete',
      },
      'execute_query completed',
    );
    return result;
  } catch (error) {
    if (error instanceof RedactorPanicError) {
      logger.error({ err: error, sqlFingerprint, code: error.code }, 'redactor panic triggered');
      return {
        status: 'error',
        sqlFingerprint,
        code: error.code,
        message: 'query blocked by hard-secret protection guard',
        tables: explainOutcome.tables,
      };
    }
    if (error instanceof QueryExecutionError) {
      return {
        status: 'error',
        sqlFingerprint,
        code: error.pgCode ?? error.code,
        message: buildExecutionErrorMessage(error),
        tables: explainOutcome.tables,
      };
    }
    throw error;
  }
}
