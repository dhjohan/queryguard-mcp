import { auditLogger } from './logger.js';
import { currentTraceId } from './requestContext.js'; /**
 * Structured audit record, one per MCP tool/resource call (Phase 6c).
 *
 * Deliberately carries the *fingerprints and verdicts*, never the query:
 * no raw SQL, no bind parameters, no PII, no tokens. `tables` is the AST
 * parser's table list; `sql_fingerprint` is the pipeline's SHA-256 of the
 * exact SQL; `trace_id` comes from the bounded, safe `x-request-id` (or
 * `null`); `sub` is the verified principal or `'anon'`.
 */

export interface AuditFields {
  /** Verified `sub`, or `undefined` (auth-disabled) -> recorded as `anon`. */
  sub?: string | undefined;
  method: string;
  tool: string;
  sqlFingerprint?: string | undefined;
  tables?: readonly string[] | undefined;
  astVerdict?: 'allow' | 'deny' | undefined;
  explainCost?: number | undefined;
  budgetVerdict?: 'ALLOW' | 'DENY' | 'NEEDS_CONFIRMATION' | undefined;
  mrtrUsed: boolean;
  maskedColumns?: readonly string[] | undefined;
  rowCount?: number | undefined;
  /** Wall-clock milliseconds for the whole call. */
  durationMs: number;
  outcome: string;
}

/** Minimal sink so tests can capture records without touching stdout. */
export interface AuditSink {
  info(obj: Record<string, unknown>, msg: string): void;
}

export function emitAudit(fields: AuditFields, sink: AuditSink = auditLogger): void {
  sink.info(
    {
      ts: new Date().toISOString(),
      trace_id: currentTraceId() ?? null,
      sub: fields.sub ?? 'anon',
      method: fields.method,
      tool: fields.tool,
      sql_fingerprint: fields.sqlFingerprint ?? null,
      tables: fields.tables ?? null,
      ast_verdict: fields.astVerdict ?? null,
      explain_cost: fields.explainCost ?? null,
      budget_verdict: fields.budgetVerdict ?? null,
      mrtr_used: fields.mrtrUsed,
      masked_columns: fields.maskedColumns ?? [],
      row_count: fields.rowCount ?? null,
      duration_ms: Math.round(fields.durationMs * 100) / 100,
      outcome: fields.outcome,
    },
    'audit',
  );
}
