import { readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import type { PiiRuleContext, PiiRuleResolver } from '../db/catalog.js';

/**
 * Guard policy schema, loader, and verdict evaluation (PLAN.md Phase 1c).
 *
 * `db/policy.yaml` is the single source of truth for what the AST firewall
 * (Phase 2), cost preflight (Phase 3), and redactor (Phase 3) enforce. This
 * module validates it strictly — unknown keys are rejected, because a
 * security file must never silently ignore a typo — and exposes typed
 * accessors. Dependency direction: `policy → db` (type-only) is allowed;
 * `src/db` never imports `src/policy`. The catalog receives its PII resolver
 * by injection via {@link createPiiRuleResolver}.
 */

/** Lowercase, unquoted SQL identifier (Postgres folds unquoted names). */
const identifierSchema = z
  .string()
  .regex(/^[a-z_][a-z0-9_]*$/, 'must be a lowercase SQL identifier');

export const piiStrategySchema = z.enum([
  'mask_email',
  'mask_phone',
  'initials',
  'redact_full',
  'hard_deny',
]);
export type PiiStrategy = z.infer<typeof piiStrategySchema>;

export const piiRuleSchema = z.strictObject({
  schema: identifierSchema,
  table: identifierSchema,
  column: identifierSchema,
  strategy: piiStrategySchema,
  // ARCHITECTURE.md §6: a classified column referenced in a predicate is a
  // binary-search exfiltration oracle, so every PII rule bans filtering. A
  // column that should be filterable simply has no PII rule (operational
  // tier); if a future tier ever needs filterable classification, relaxing
  // this literal is a deliberate, reviewed change.
  allow_filter: z.literal(false),
});
export type PiiRule = z.infer<typeof piiRuleSchema>;

export const limitsSchema = z
  .strictObject({
    default_row_limit: z.int().positive(),
    max_row_limit: z.int().positive(),
    max_result_bytes: z.int().positive(),
    statement_timeout_ms: z.int().positive(),
  })
  .superRefine((limits, ctx) => {
    if (limits.default_row_limit > limits.max_row_limit) {
      ctx.addIssue({
        code: 'custom',
        path: ['default_row_limit'],
        message: 'default_row_limit must not exceed max_row_limit',
      });
    }
  });
export type Limits = z.infer<typeof limitsSchema>;

export const budgetsSchema = z
  .strictObject({
    soft_total_cost: z.number().positive(),
    soft_rows: z.int().positive(),
    hard_total_cost: z.number().positive(),
    hard_rows: z.int().positive(),
    block_seq_scan_over_rows: z.int().positive(),
  })
  .superRefine((budgets, ctx) => {
    if (budgets.soft_total_cost >= budgets.hard_total_cost) {
      ctx.addIssue({
        code: 'custom',
        path: ['soft_total_cost'],
        message: 'soft_total_cost must be below hard_total_cost',
      });
    }
    if (budgets.soft_rows >= budgets.hard_rows) {
      ctx.addIssue({
        code: 'custom',
        path: ['soft_rows'],
        message: 'soft_rows must be below hard_rows',
      });
    }
  });
export type Budgets = z.infer<typeof budgetsSchema>;

export const budgetVerdictSchema = z.enum(['ALLOW', 'NEEDS_CONFIRMATION', 'DENY']);
export type BudgetVerdict = z.infer<typeof budgetVerdictSchema>;

const costZoneSchema = z.enum(['under_soft', 'over_soft', 'over_hard', 'any']);
const seqScanZoneSchema = z.enum(['under_block', 'over_block', 'any']);

export const verdictRuleSchema = z.strictObject({
  verdict: budgetVerdictSchema,
  // Omitted (or `any`) metrics match unconditionally; an empty `when` is the
  // catch-all. See db/policy.yaml for the zone semantics.
  when: z.strictObject({
    total_cost: costZoneSchema.optional(),
    rows: costZoneSchema.optional(),
    seq_scan_rows: seqScanZoneSchema.optional(),
  }),
});
export type VerdictRule = z.infer<typeof verdictRuleSchema>;

const verdictMatrixSchema = z
  .array(verdictRuleSchema)
  .min(1)
  .superRefine((matrix, ctx) => {
    // First-match-wins evaluation means an empty `when` is only meaningful as
    // the FINAL catch-all; a mid-list empty `when` would match every query and
    // shadow all later rules, so it is rejected too.
    for (let index = 0; index < matrix.length; index++) {
      const rule = matrix[index];
      if (rule === undefined) {
        continue;
      }
      const isLast = index === matrix.length - 1;
      const isEmptyWhen = Object.keys(rule.when).length === 0;
      if (isLast && !isEmptyWhen) {
        ctx.addIssue({
          code: 'custom',
          path: [index, 'when'],
          message: 'verdict_matrix must end with a catch-all rule (empty `when`)',
        });
      } else if (!isLast && isEmptyWhen) {
        ctx.addIssue({
          code: 'custom',
          path: [index, 'when'],
          message:
            'only the final verdict_matrix rule may have an empty `when`; ' +
            'a mid-list catch-all would shadow every later rule',
        });
      }
    }
  });
export type VerdictMatrix = z.infer<typeof verdictMatrixSchema>;

export const policySchema = z.strictObject({
  version: z.literal(1),
  schemas: z.strictObject({ allowed: z.array(identifierSchema).min(1) }),
  tables: z.strictObject({ denied: z.array(identifierSchema) }),
  limits: limitsSchema,
  budgets: budgetsSchema,
  functions: z.strictObject({ denied: z.array(identifierSchema) }),
  pii: z.strictObject({ rules: z.array(piiRuleSchema) }).superRefine((pii, ctx) => {
    const seen = new Set<string>();
    pii.rules.forEach((rule, index) => {
      const key = `${rule.schema}.${rule.table}.${rule.column}`;
      if (seen.has(key)) {
        ctx.addIssue({
          code: 'custom',
          path: ['rules', index],
          message: `duplicate PII rule for ${key}`,
        });
      }
      seen.add(key);
    });
  }),
  verdict_matrix: verdictMatrixSchema,
});
export type Policy = z.infer<typeof policySchema>;

/** Raised when the policy file cannot be read, parsed, or validated. */
export class PolicyLoadError extends Error {
  readonly issues: readonly string[];

  constructor(message: string, issues: readonly string[] = []) {
    super(
      issues.length > 0
        ? `${message}:\n${issues.map((issue) => `  - ${issue}`).join('\n')}`
        : message,
    );
    this.name = 'PolicyLoadError';
    this.issues = issues;
  }
}

/**
 * Reads, parses, and strictly validates a policy file. Fails loudly: a
 * malformed guard policy must stop startup, not degrade protection.
 */
export function loadPolicy(path: string): Policy {
  let source: string;
  try {
    source = readFileSync(path, 'utf8');
  } catch (error) {
    throw new PolicyLoadError(`cannot read policy file '${path}'`, [describe(error)]);
  }

  let raw: unknown;
  try {
    raw = parseYaml(source);
  } catch (error) {
    throw new PolicyLoadError(`policy file '${path}' is not valid YAML`, [describe(error)]);
  }

  const result = policySchema.safeParse(raw);
  if (!result.success) {
    const issues = result.error.issues.map(
      (issue) => `${issue.path.map(String).join('.') || '(root)'}: ${issue.message}`,
    );
    throw new PolicyLoadError(`policy file '${path}' failed validation`, issues);
  }
  return result.data;
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Full PII rule for a column, if any (Phase 2b/3 need strategy + allow_filter). */
export function findPiiRule(policy: Policy, column: PiiRuleContext): PiiRule | undefined {
  return policy.pii.rules.find(
    (rule) =>
      rule.schema === column.schema && rule.table === column.table && rule.column === column.column,
  );
}

/**
 * Adapts the policy to the catalog's injected-resolver contract
 * (`src/db/catalog.ts`): the strategy name per column, or `null` for
 * operational columns. Structurally a `PiiRuleResolver`, so the composition
 * root can wire policy and catalog without `src/db` importing `src/policy`.
 */
export function createPiiRuleResolver(policy: Policy): PiiRuleResolver {
  const rules = new Map<string, PiiRule>();
  for (const rule of policy.pii.rules) {
    rules.set(`${rule.schema}.${rule.table}.${rule.column}`, rule);
  }
  return (column: PiiRuleContext): string | null =>
    rules.get(`${column.schema}.${column.table}.${column.column}`)?.strategy ?? null;
}

/** Planner metrics the verdict matrix is evaluated against (Phase 3 computes). */
export interface BudgetMetrics {
  /** `rootTotalCost` of the EXPLAIN plan tree. */
  totalCost: number;
  /** Estimated rows at the plan root. */
  rows: number;
  /** Largest Seq Scan row estimate anywhere in the plan tree. */
  seqScanRows: number;
}

function costZone(
  value: number,
  soft: number,
  hard: number,
): 'under_soft' | 'over_soft' | 'over_hard' {
  if (value <= soft) {
    return 'under_soft';
  }
  if (value <= hard) {
    return 'over_soft';
  }
  return 'over_hard';
}

function seqScanZone(value: number, blockOverRows: number): 'under_block' | 'over_block' {
  return value <= blockOverRows ? 'under_block' : 'over_block';
}

function ruleMatches(rule: VerdictRule, metrics: BudgetMetrics, policy: Policy): boolean {
  const { budgets } = policy;
  const when = rule.when;
  if (
    when.total_cost !== undefined &&
    when.total_cost !== 'any' &&
    when.total_cost !==
      costZone(metrics.totalCost, budgets.soft_total_cost, budgets.hard_total_cost)
  ) {
    return false;
  }
  if (
    when.rows !== undefined &&
    when.rows !== 'any' &&
    when.rows !== costZone(metrics.rows, budgets.soft_rows, budgets.hard_rows)
  ) {
    return false;
  }
  if (
    when.seq_scan_rows !== undefined &&
    when.seq_scan_rows !== 'any' &&
    when.seq_scan_rows !== seqScanZone(metrics.seqScanRows, budgets.block_seq_scan_over_rows)
  ) {
    return false;
  }
  return true;
}

/**
 * First-match evaluation of the policy's verdict matrix: rules are checked
 * top-to-bottom and the first whose `when` clauses all match wins. The schema
 * requires the final rule to be a catch-all, so the fail-closed `DENY` below
 * is defense in depth, not a reachable path for valid policies.
 */
export function evaluateBudgetVerdict(metrics: BudgetMetrics, policy: Policy): BudgetVerdict {
  for (const rule of policy.verdict_matrix) {
    if (ruleMatches(rule, metrics, policy)) {
      return rule.verdict;
    }
  }
  return 'DENY';
}
