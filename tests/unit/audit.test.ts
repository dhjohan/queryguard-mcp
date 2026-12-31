import { describe, expect, it } from 'vitest';
import { type AuditSink, emitAudit } from '../../src/observability/audit.js';
import { runWithRequestContext } from '../../src/observability/requestContext.js';

/**
 * Phase 6c unit suite: the structured audit record. Captures records with a
 * fake sink and asserts the frozen field set (15 keys), the `anon` default,
 * the trace-id binding via AsyncLocalStorage, and the content policy (no SQL
 * text, no tokens - fingerprints and verdicts only).
 */

function capture(): {
  sink: AuditSink;
  records: Array<Record<string, unknown>>;
  messages: string[];
} {
  const records: Array<Record<string, unknown>> = [];
  const messages: string[] = [];
  const sink: AuditSink = {
    info(obj, msg) {
      records.push(obj);
      messages.push(msg);
    },
  };
  return { sink, records, messages };
}

describe('Phase 6c - emitAudit', () => {
  it('emits exactly the 15 documented fields with nulls for absent values', () => {
    const { sink, records, messages } = capture();
    emitAudit(
      {
        method: 'tools/call',
        tool: 'inspect_table',
        mrtrUsed: false,
        durationMs: 3.456,
        outcome: 'complete',
      },
      sink,
    );
    expect(records).toHaveLength(1);
    const record = records[0] as Record<string, unknown>;
    expect(Object.keys(record).sort()).toEqual(
      [
        'ts',
        'trace_id',
        'sub',
        'method',
        'tool',
        'sql_fingerprint',
        'tables',
        'ast_verdict',
        'explain_cost',
        'budget_verdict',
        'mrtr_used',
        'masked_columns',
        'row_count',
        'duration_ms',
        'outcome',
      ].sort(),
    );
    expect(record).toMatchObject({
      trace_id: null,
      sub: 'anon',
      method: 'tools/call',
      tool: 'inspect_table',
      sql_fingerprint: null,
      tables: null,
      ast_verdict: null,
      explain_cost: null,
      budget_verdict: null,
      mrtr_used: false,
      masked_columns: [],
      row_count: null,
      duration_ms: 3.46,
      outcome: 'complete',
    });
    expect(typeof record.ts).toBe('string');
    expect(new Date(record.ts as string).toString()).not.toBe('Invalid Date');
    expect(messages).toEqual(['audit']);
  });

  it('carries fingerprint, tables, verdicts, masking and principal when present', () => {
    const { sink, records } = capture();
    emitAudit(
      {
        sub: 'user-123',
        method: 'tools/call',
        tool: 'execute_query',
        sqlFingerprint: 'a'.repeat(64),
        tables: ['public.users'],
        astVerdict: 'allow',
        explainCost: 1414.25,
        budgetVerdict: 'NEEDS_CONFIRMATION',
        mrtrUsed: true,
        maskedColumns: ['email', 'ssn'],
        rowCount: 42,
        durationMs: 12.3456,
        outcome: 'complete',
      },
      sink,
    );
    expect(records[0]).toMatchObject({
      sub: 'user-123',
      sql_fingerprint: 'a'.repeat(64),
      tables: ['public.users'],
      ast_verdict: 'allow',
      explain_cost: 1414.25,
      budget_verdict: 'NEEDS_CONFIRMATION',
      mrtr_used: true,
      masked_columns: ['email', 'ssn'],
      row_count: 42,
      duration_ms: 12.35,
    });
  });

  it('binds the ambient trace id from the request context (AsyncLocalStorage)', () => {
    const { sink, records } = capture();
    runWithRequestContext({ traceId: 'req-abc-123' }, () => {
      emitAudit(
        {
          method: 'tools/call',
          tool: 'inspect_table',
          mrtrUsed: false,
          durationMs: 1,
          outcome: 'complete',
        },
        sink,
      );
    });
    expect(records[0]?.trace_id).toBe('req-abc-123');
  });
});
