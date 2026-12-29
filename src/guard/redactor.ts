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
    const masked = applyStrategy(rule.strategy, row[field.name], rule.key);
    // defineProperty (not assignment) guarantees the masked value lands as an
    // own property even when the column is named `__proto__`, where plain
    // assignment would hit the Object.prototype setter and leave the raw value
    // in place (a masking bypass) instead of overwriting it.
    Object.defineProperty(out, field.name, {
      value: masked,
      writable: true,
      enumerable: true,
      configurable: true,
    });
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
  // Dedupe (first-seen order): the same column can appear more than once in a
  // result (e.g. `SELECT email, email`), and maskedColumns lists distinct
  // policy columns whose values were masked.
  const maskedColumns = [...new Set(rules.map((rule) => rule.key))];

  let rows = input.rows.map((row) => applyRulesToRow(row, rules, input.fields));

  let truncated = false;
  let truncationReason: 'row_cap' | 'byte_cap' | undefined;

  const maxRowLimit = deps.policy.limits.max_row_limit;
  if (rows.length > maxRowLimit) {
    rows = rows.slice(0, maxRowLimit);
    truncated = true;
    truncationReason = 'row_cap';
  }

  // Byte cap: drop trailing rows until the serialized payload fits. Measured
  // in UTF-8 bytes (the true wire payload size, not UTF-16 code units) and
  // computed incrementally so it stays O(n) instead of re-serializing the
  // whole array per dropped row. The `{"rows":[]}` wrapper is 11 bytes; each
  // kept row adds its own JSON plus one comma separator, so the total for k
  // kept rows is sum(rowBytes) + k + 10.
  const rowBytes = rows.map((row) => Buffer.byteLength(JSON.stringify(row), 'utf8'));
  let keptCount = rows.length;
  let keptRowBytes = rowBytes.reduce((sum, bytes) => sum + bytes, 0);
  let totalBytes = keptRowBytes + keptCount + 10;
  while (keptCount > 0 && totalBytes > deps.policy.limits.max_result_bytes) {
    keptCount -= 1;
    keptRowBytes -= rowBytes[keptCount] ?? 0;
    totalBytes = keptRowBytes + keptCount + 10;
  }
  if (keptCount < rows.length) {
    rows = rows.slice(0, keptCount);
    truncated = true;
    truncationReason = 'byte_cap';
  }

  const result: RedactedResult = { rows, truncated, maskedColumns };
  if (truncationReason !== undefined) {
    result.truncation_reason = truncationReason;
  }
  return result;
}
