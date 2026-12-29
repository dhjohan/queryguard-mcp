import type { Catalog } from '../db/catalog.js';
import type { PiiStrategy, Policy } from '../policy/schema.js';

/**
 * Output redactor (PLAN.md Phase 3b).
 *
 * Every result row passes the redactor before it leaves the process.
 * Masking is resolved through the catalog OIDs (`result.fields`
 * tableID/columnID -> catalog column -> policy PII rule), so aliases
 * cannot bypass it. Truncation is incremental: row cap first, then byte
 * cap.
 */

/** A pg result field, as surfaced by the driver. */
export interface QueryField {
  name: string;
  tableID: number;
  columnID: number;
}

/** A pg result row (keyed by field name). */
export type QueryRow = Record<string, unknown>;

export interface RedactedResult {
  rows: QueryRow[];
  truncated: boolean;
  truncation_reason?: 'row_cap' | 'byte_cap';
  /** Policy PII keys (`schema.table.column`) whose values were masked. */
  maskedColumns: string[];
}

export interface RedactorDeps {
  policy: Policy;
  catalog: Catalog;
}

/** Thrown when a hard_deny (revoked) column still carries a value. */
export class RedactorPanicError extends Error {
  readonly code = 'hard_deny_value_present' as const;
}

function maskEmail(value: string): string {
  const at = value.indexOf('@');
  if (at <= 0) {
    return '***';
  }
  return `${value.slice(0, 1)}***@${value.slice(at + 1)}`;
}

function maskPhone(value: string): string {
  if (value.length <= 4) {
    return '***';
  }
  return `***-***-${value.slice(-4)}`;
}

function maskInitials(value: string): string {
  return value
    .trim()
    .split(/\s+/)
    .map((token) => (token.length > 0 ? token[0] : token))
    .join(' ');
}

function redactFull(): string {
  return '[redacted]';
}

function applyStrategy(strategy: PiiStrategy, value: unknown, columnKey: string): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (strategy === 'hard_deny') {
    throw new RedactorPanicError(
      `redactor panic: hard_deny column ${columnKey} still has a value; ` +
        'the column must be revoked at the role level',
    );
  }
  if (typeof value !== 'string') {
    if (strategy === 'redact_full') {
      return redactFull();
    }
    return value;
  }
  switch (strategy) {
    case 'mask_email':
      return maskEmail(value);
    case 'mask_phone':
      return maskPhone(value);
    case 'initials':
      return maskInitials(value);
    case 'redact_full':
      return redactFull();
    default:
      return value;
  }
}

interface ColumnRule {
  index: number;
  strategy: PiiStrategy;
  key: string;
}

/** Resolves the PII rules for each result field via catalog OIDs. */
async function resolveColumnRules(
  fields: readonly QueryField[],
  catalog: Catalog,
): Promise<readonly ColumnRule[]> {
  const rules: ColumnRule[] = [];
  for (let index = 0; index < fields.length; index++) {
    const field = fields[index];
    if (field === undefined) {
      break;
    }
    const column = await catalog.getColumn(field.tableID, field.columnID);
    if (column !== undefined && column.piiRule !== null) {
      // The catalog deliberately types piiRule as an opaque string; the
      // policy resolver only ever stores valid strategy names.
      rules.push({
        index,
        strategy: column.piiRule as PiiStrategy,
        key: `${column.schema}.${column.table}.${column.column}`,
      });
    }
  }
  return rules;
}

function applyRulesToRow(
  row: QueryRow,
  rules: readonly ColumnRule[],
  fields: readonly QueryField[],
): QueryRow {
  const out: QueryRow = { ...row };
  for (const rule of rules) {
    const field = fields[rule.index];
    if (field === undefined) {
      continue;
    }
    out[field.name] = applyStrategy(rule.strategy, row[field.name], rule.key);
  }
  return out;
}

/**
 * Redacts a result set (fields + rows) and enforces the row and byte caps
 * from the policy limits.
 */
export async function redactResult(
  input: { fields: readonly QueryField[]; rows: readonly QueryRow[] },
  deps: RedactorDeps,
): Promise<RedactedResult> {
  const rules = await resolveColumnRules(input.fields, deps.catalog);
  const maskedColumns = rules.map((rule) => rule.key);

  let rows = input.rows.map((row) => applyRulesToRow(row, rules, input.fields));

  let truncated = false;
  let truncationReason: 'row_cap' | 'byte_cap' | undefined;

  const maxRowLimit = deps.policy.limits.max_row_limit;
  if (rows.length > maxRowLimit) {
    rows = rows.slice(0, maxRowLimit);
    truncated = true;
    truncationReason = 'row_cap';
  }

  // Byte cap: drop trailing rows until the serialized payload fits.
  const lengthAfterRowCap = rows.length;
  while (rows.length > 0) {
    if (JSON.stringify({ rows }).length <= deps.policy.limits.max_result_bytes) {
      break;
    }
    rows = rows.slice(0, rows.length - 1);
  }
  if (rows.length < lengthAfterRowCap) {
    truncated = true;
    truncationReason = 'byte_cap';
  }

  const result: RedactedResult = { rows, truncated, maskedColumns };
  if (truncationReason !== undefined) {
    result.truncation_reason = truncationReason;
  }
  return result;
}
