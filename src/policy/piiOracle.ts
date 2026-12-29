import type { Policy } from './schema.js';

/**
 * PII oracle defense — Phase 2b (PLAN.md).
 *
 * Operates on an already-parsed SELECT tree (the AST firewall parsed it; this
 * module never imports the parser). It enforces the two exfiltration channels
 * ARCHITECTURE.md §6 closes independently:
 *
 * 1. **Predicate oracle** — a reference to an `allow_filter: false` column in
 *    WHERE / HAVING / GROUP BY / ORDER BY / DISTINCT / window / JOIN
 *    predicates lets an attacker binary-search the column. Rejected.
 * 2. **Projection expression** — `result.fields` reports `tableID = 0` for
 *    expressions (verified empirically), so the OID-based redactor cannot mask
 *    `left(email, 3)` / `to_jsonb(u)` / `(SELECT email …)`. Any PII column
 *    inside a projection expression, or a whole-row reference to a PII-bearing
 *    relation, is rejected.
 *
 * A **bare** projection of a PII column is allowed: PostgreSQL resolves it to
 * the base-table OID even through CTEs, subqueries, aliases, renames, stars,
 * and MATERIALIZED CTEs (verified empirically), so the redactor can mask it.
 *
 * CTE and subquery columns are tracked by **lineage**: a derived relation's
 * PII column set is computed from its query's target list, so an outer query
 * filtering or expressing over a CTE-wrapped PII column is caught too.
 *
 * Known limitation: plain **views** wrapping PII are not resolved here — the
 * firewall has no catalog, so a view's columns are unknown. The sandbox defines
 * no views; catalog-backed view lineage is deferred to Phase 3 / ADR 003.
 */

/** Block reasons for PII violations (mirrored into the firewall's rule set). */
export type PiiRule = 'pii_predicate_oracle' | 'pii_projection_expression';

export interface PiiVerdict {
  ok: boolean;
  rule?: PiiRule;
  reason?: string;
}

/** Unqualified names resolve through the role's pinned search_path. */
const DEFAULT_SCHEMA = 'public';

class PiiRejection extends Error {
  readonly rule: PiiRule;

  constructor(rule: PiiRule, reason: string) {
    super(reason);
    this.name = 'PiiRejection';
    this.rule = rule;
  }
}

// --- policy index -----------------------------------------------------------

interface PiiIndex {
  columnsFor(schema: string, table: string): Set<string>;
  isPii(schema: string, table: string, column: string): boolean;
}

/**
 * Indexes the policy's PII rules. The Zod schema forces `allow_filter: false`
 * on every rule, so every rule here is an oracle-defense column; the guard is
 * kept explicit for clarity.
 */
function buildPiiIndex(policy: Policy): PiiIndex {
  const byTable = new Map<string, Set<string>>();
  for (const rule of policy.pii.rules) {
    if (rule.allow_filter) {
      continue;
    }
    const key = `${rule.schema}.${rule.table}`;
    const columns = byTable.get(key) ?? new Set<string>();
    columns.add(rule.column);
    byTable.set(key, columns);
  }
  return {
    columnsFor(schema, table) {
      return byTable.get(`${schema}.${table}`) ?? new Set<string>();
    },
    isPii(schema, table, column) {
      return byTable.get(`${schema}.${table}`)?.has(column) ?? false;
    },
  };
}

// --- scope ------------------------------------------------------------------

interface Relation {
  kind: 'base' | 'derived';
  /** Column names carrying PII (base: from policy; derived: from lineage). */
  piiColumns: Set<string>;
  /** True when the relation has at least one PII column (whole-row leaks). */
  hasPii: boolean;
}

interface Scope {
  /** alias / table / CTE name -> relation */
  relations: Map<string, Relation>;
  /** every relation visible here, for unqualified column resolution */
  all: Relation[];
}

interface Ctx {
  index: PiiIndex;
}

interface SelectOutcome {
  /** True when any output column carries PII (used to reject SubLinks). */
  producesPii: boolean;
  /** Names of output columns carrying PII (used for derived-relation lineage). */
  outputPiiColumns: Set<string>;
}

interface ColumnRefClass {
  kind: 'column' | 'star' | 'wholerow';
  pii: boolean;
  columnName?: string;
  /** For stars: the covered PII column names (lineage). */
  piiColumnNames?: string[];
}

interface PiiFinding {
  rule: PiiRule;
  reason: string;
}

// --- tree helpers (self-contained; the parser tree is plain JSON) -----------

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * Normalizes a SELECT position to the statement's data object. Node positions
 * (CTE queries, subselects, sublinks, set-operation branches) arrive as the
 * single-key wrapper `{ SelectStmt: data }`; the entry point may already pass
 * unwrapped data. Both forms resolve to `data`.
 */
function unwrapSelectNode(node: unknown): Record<string, unknown> | undefined {
  const record = asRecord(node);
  if (record === undefined) {
    return undefined;
  }
  const wrapped = asRecord(record.SelectStmt);
  return wrapped ?? record;
}

function emptyScope(): Scope {
  return { relations: new Map(), all: [] };
}

function addRelation(scope: Scope, key: string, relation: Relation): void {
  scope.relations.set(key, relation);
  if (!scope.all.includes(relation)) {
    scope.all.push(relation);
  }
}

// --- entry point ------------------------------------------------------------

/**
 * Validates the PII-oracle rules over a parsed SELECT tree (an `ExplainStmt`
 * must be unwrapped to its inner SELECT by the caller). Throws nothing: the
 * first violation is returned as a deny verdict.
 */
export function validatePiiOracle(selectStmt: unknown, policy: Policy): PiiVerdict {
  const ctx: Ctx = { index: buildPiiIndex(policy) };
  try {
    analyzeSelect(selectStmt, emptyScope(), ctx);
    return { ok: true };
  } catch (error) {
    if (error instanceof PiiRejection) {
      return { ok: false, rule: error.rule, reason: error.message };
    }
    throw error;
  }
}

// --- statement analysis -----------------------------------------------------

function analyzeSelect(select: unknown, inherited: Scope, ctx: Ctx): SelectOutcome {
  const sel = unwrapSelectNode(select);
  if (sel === undefined) {
    return { producesPii: false, outputPiiColumns: new Set() };
  }

  // Scope = inherited (correlated subqueries) + this query's CTEs + FROM.
  const scope: Scope = { relations: new Map(inherited.relations), all: [...inherited.all] };

  // CTEs first, in order: a later CTE may reference an earlier one.
  const ctes = asRecord(sel.withClause)?.ctes;
  if (Array.isArray(ctes)) {
    for (const cte of ctes) {
      const cteRec = asRecord(asRecord(cte)?.CommonTableExpr);
      const ctename = cteRec?.ctename;
      if (typeof ctename !== 'string') {
        continue;
      }
      const outcome = analyzeSelect(cteRec?.ctequery, scope, ctx);
      addRelation(scope, ctename, derivedRelation(outcome));
    }
  }

  processFrom(sel.fromClause, scope, ctx);

  const outcome = validateProjectionsAndPredicates(sel, scope, ctx);

  // Set operations: validate each branch, then the outer clauses (ORDER BY /
  // LIMIT on the union result) against a synthetic relation of the branches'
  // output PII columns.
  const op = sel.op;
  if (
    typeof op === 'string' &&
    op !== 'SETOP_NONE' &&
    sel.larg !== undefined &&
    sel.rarg !== undefined
  ) {
    // Branches see everything visible here (inherited + outer CTEs), so a
    // branch may reference a CTE defined outside the union.
    const branchScope = scope;
    const larg = analyzeSelect(sel.larg, branchScope, ctx);
    const rarg = analyzeSelect(sel.rarg, branchScope, ctx);
    const unionPii = new Set<string>([...larg.outputPiiColumns, ...rarg.outputPiiColumns]);
    const outerScope: Scope = {
      relations: new Map(),
      all: [derivedRelation({ producesPii: unionPii.size > 0, outputPiiColumns: unionPii })],
    };
    rejectPredicate(sel.sortClause, outerScope, ctx);
    rejectPredicate(sel.groupClause, outerScope, ctx);
    rejectPredicate(sel.havingClause, outerScope, ctx);
    for (const column of unionPii) {
      outcome.outputPiiColumns.add(column);
    }
    outcome.producesPii =
      outcome.producesPii || larg.producesPii || rarg.producesPii || unionPii.size > 0;
  }

  return outcome;
}

function derivedRelation(outcome: SelectOutcome): Relation {
  return {
    kind: 'derived',
    piiColumns: outcome.outputPiiColumns,
    hasPii: outcome.outputPiiColumns.size > 0,
  };
}

function processFrom(fromClause: unknown, scope: Scope, ctx: Ctx): void {
  if (!Array.isArray(fromClause)) {
    return;
  }
  for (const item of fromClause) {
    processFromItem(item, scope, ctx);
  }
}

function processFromItem(item: unknown, scope: Scope, ctx: Ctx): void {
  const record = asRecord(item);
  if (record === undefined) {
    return;
  }
  if (record.RangeVar !== undefined) {
    registerRangeVar(record.RangeVar, scope, ctx);
    return;
  }
  if (record.JoinExpr !== undefined) {
    const join = asRecord(record.JoinExpr);
    if (join === undefined) {
      return;
    }
    processFromItem(join.larg, scope, ctx);
    processFromItem(join.rarg, scope, ctx);
    if (join.quals !== undefined) {
      rejectPredicate(join.quals, scope, ctx);
    }
    if (join.usingClause !== undefined) {
      rejectUsingClause(join.usingClause, scope);
    }
    return;
  }
  if (record.RangeSubselect !== undefined) {
    const sub = asRecord(record.RangeSubselect);
    const alias = asRecord(sub?.alias)?.aliasname;
    if (typeof alias !== 'string') {
      return;
    }
    const outcome = analyzeSelect(sub?.subquery, scope, ctx);
    addRelation(scope, alias, derivedRelation(outcome));
  }
  // RangeFunction and other FROM items introduce no base-table PII columns.
}

function registerRangeVar(rangeVar: unknown, scope: Scope, ctx: Ctx): void {
  const rv = asRecord(rangeVar);
  const relname = rv?.relname;
  if (rv === undefined || typeof relname !== 'string') {
    return;
  }
  const alias = asRecord(rv.alias)?.aliasname;
  const key = typeof alias === 'string' ? alias : relname;

  // A RangeVar naming a CTE references that derived relation, not a table.
  const cte = scope.relations.get(relname);
  if (cte !== undefined && cte.kind === 'derived') {
    if (typeof alias === 'string' && alias !== relname) {
      addRelation(scope, alias, cte);
    }
    return;
  }

  const schemaname = typeof rv.schemaname === 'string' ? rv.schemaname : undefined;
  const schema = schemaname ?? DEFAULT_SCHEMA;
  const piiColumns = ctx.index.columnsFor(schema, relname);
  addRelation(scope, key, { kind: 'base', piiColumns, hasPii: piiColumns.size > 0 });
}

// --- clause validation ------------------------------------------------------

function validateProjectionsAndPredicates(
  sel: Record<string, unknown>,
  scope: Scope,
  ctx: Ctx,
): SelectOutcome {
  const outputPiiColumns = new Set<string>();
  let producesPii = false;

  const targetList = sel.targetList;
  if (Array.isArray(targetList)) {
    for (const target of targetList) {
      const res = validateProjectionTarget(target, scope, ctx);
      if (res.pii) {
        producesPii = true;
        for (const name of res.outputPiiNames) {
          outputPiiColumns.add(name);
        }
      }
    }
  }

  rejectPredicate(sel.whereClause, scope, ctx);
  rejectPredicate(sel.havingClause, scope, ctx);
  rejectPredicate(sel.groupClause, scope, ctx);
  rejectPredicate(sel.sortClause, scope, ctx);
  rejectPredicate(sel.distinctClause, scope, ctx);
  rejectPredicate(sel.windowClause, scope, ctx);

  return { producesPii, outputPiiColumns };
}

function validateProjectionTarget(
  target: unknown,
  scope: Scope,
  ctx: Ctx,
): { pii: boolean; outputPiiNames: string[] } {
  // The target list wraps each entry as `{ ResTarget: { val, name?, location } }`.
  const res = asRecord(asRecord(target)?.ResTarget) ?? asRecord(target);
  if (res === undefined) {
    return { pii: false, outputPiiNames: [] };
  }
  const val = res.val;
  const alias = typeof res.name === 'string' ? res.name : undefined;

  // Bare column reference: maskable per-column, so allowed even when PII —
  // except a whole-row reference (a composite, reported as tableID 0).
  if (asRecord(val)?.ColumnRef !== undefined) {
    const classified = analyzeColumnRef(asRecord(val)?.ColumnRef, scope, ctx);
    if (classified.kind === 'wholerow') {
      if (classified.pii) {
        throw new PiiRejection(
          'pii_projection_expression',
          'whole-row reference to a PII-bearing relation is not maskable',
        );
      }
      return { pii: false, outputPiiNames: [] };
    }
    if (classified.kind === 'star') {
      return { pii: classified.pii, outputPiiNames: classified.piiColumnNames ?? [] };
    }
    const columnName = classified.columnName ?? '';
    return {
      pii: classified.pii,
      outputPiiNames: classified.pii && columnName !== '' ? [alias ?? columnName] : [],
    };
  }

  // Any other projection value is an expression (tableID 0): PII inside it is
  // not maskable, so reject.
  const finding = scanExpression(val, scope, ctx, 'pii_projection_expression');
  if (finding !== null) {
    throw new PiiRejection(finding.rule, finding.reason);
  }
  return { pii: false, outputPiiNames: [] };
}

function rejectPredicate(node: unknown, scope: Scope, ctx: Ctx): void {
  const finding = scanExpression(node, scope, ctx, 'pii_predicate_oracle');
  if (finding !== null) {
    throw new PiiRejection(finding.rule, finding.reason);
  }
}

function rejectUsingClause(usingClause: unknown, scope: Scope): void {
  if (!Array.isArray(usingClause)) {
    return;
  }
  for (const entry of usingClause) {
    const column = asRecord(asRecord(entry)?.String)?.sval;
    if (typeof column !== 'string') {
      continue;
    }
    for (const relation of scope.all) {
      if (relation.piiColumns.has(column)) {
        throw new PiiRejection(
          'pii_predicate_oracle',
          `JOIN USING column '${column}' is PII (allow_filter: false)`,
        );
      }
    }
  }
}

// --- expression scanning ----------------------------------------------------

/**
 * Walks an expression subtree; returns the first PII violation. Column refs
 * and sublinks are checked specially; everything else is recursed into.
 */
function scanExpression(node: unknown, scope: Scope, ctx: Ctx, rule: PiiRule): PiiFinding | null {
  if (Array.isArray(node)) {
    for (const item of node) {
      const finding = scanExpression(item, scope, ctx, rule);
      if (finding !== null) {
        return finding;
      }
    }
    return null;
  }
  const record = asRecord(node);
  if (record === undefined) {
    return null;
  }
  for (const [key, value] of Object.entries(record)) {
    if (key === 'ColumnRef') {
      const finding = checkColumnRef(value, scope, ctx, rule);
      if (finding !== null) {
        return finding;
      }
      continue;
    }
    if (key === 'SubLink') {
      const finding = checkSubLink(value, scope, ctx, rule);
      if (finding !== null) {
        return finding;
      }
      continue;
    }
    const finding = scanExpression(value, scope, ctx, rule);
    if (finding !== null) {
      return finding;
    }
  }
  return null;
}

function checkColumnRef(
  columnRef: unknown,
  scope: Scope,
  ctx: Ctx,
  rule: PiiRule,
): PiiFinding | null {
  const classified = analyzeColumnRef(columnRef, scope, ctx);
  if (classified.kind === 'star' || !classified.pii) {
    return null;
  }
  if (classified.kind === 'wholerow') {
    return { rule, reason: 'whole-row reference to a PII-bearing relation' };
  }
  return { rule, reason: `column '${classified.columnName ?? '?'}' is PII (allow_filter: false)` };
}

function checkSubLink(subLink: unknown, scope: Scope, ctx: Ctx, rule: PiiRule): PiiFinding | null {
  const subselect = asRecord(subLink)?.subselect;
  if (subselect === undefined) {
    return null;
  }
  const outcome = analyzeSelect(subselect, scope, ctx);
  if (outcome.producesPii) {
    return { rule, reason: 'subquery returns PII columns through an expression' };
  }
  return null;
}

// --- column reference classification ---------------------------------------

function analyzeColumnRef(columnRef: unknown, scope: Scope, ctx: Ctx): ColumnRefClass {
  const fields = asRecord(columnRef)?.fields;
  if (!Array.isArray(fields)) {
    return { kind: 'column', pii: false };
  }
  const parts: string[] = [];
  let hasStar = false;
  for (const field of fields) {
    const rec = asRecord(field);
    if (rec === undefined) {
      continue;
    }
    if (rec.A_Star !== undefined) {
      hasStar = true;
      continue;
    }
    const sval = asRecord(rec.String)?.sval;
    if (typeof sval === 'string') {
      parts.push(sval);
    }
  }

  if (hasStar) {
    return classifyStar(parts, scope, ctx);
  }
  if (parts.length === 0) {
    return { kind: 'column', pii: false };
  }

  if (parts.length === 1) {
    const column = parts[0];
    if (column === undefined) {
      return { kind: 'column', pii: false };
    }
    const relation = scope.relations.get(column);
    if (relation !== undefined) {
      // Single field naming a relation = whole-row (composite) reference.
      return { kind: 'wholerow', pii: relation.hasPii };
    }
    return unqualifiedColumn(column, scope);
  }

  if (parts.length === 2) {
    const [qualifier, column] = parts;
    if (qualifier !== undefined && column !== undefined) {
      const relation = scope.relations.get(qualifier);
      if (relation !== undefined) {
        return { kind: 'column', pii: relation.piiColumns.has(column), columnName: column };
      }
    }
    // Unresolvable qualifier: fall back to a conservative any-relation check.
    return unqualifiedColumn(parts[1] ?? '', scope);
  }

  const [schema, table, column] = parts;
  if (schema !== undefined && table !== undefined && column !== undefined) {
    return { kind: 'column', pii: ctx.index.isPii(schema, table, column), columnName: column };
  }
  return { kind: 'column', pii: false };
}

function classifyStar(parts: string[], scope: Scope, ctx: Ctx): ColumnRefClass {
  if (parts.length === 0) {
    // `*` — every relation in scope.
    const piiColumnNames = new Set<string>();
    let pii = false;
    for (const relation of scope.all) {
      if (relation.hasPii) {
        pii = true;
        for (const column of relation.piiColumns) {
          piiColumnNames.add(column);
        }
      }
    }
    return { kind: 'star', pii, piiColumnNames: [...piiColumnNames] };
  }
  if (parts.length === 1) {
    const relation = scope.relations.get(parts[0] ?? '');
    if (relation === undefined) {
      return { kind: 'star', pii: false, piiColumnNames: [] };
    }
    return { kind: 'star', pii: relation.hasPii, piiColumnNames: [...relation.piiColumns] };
  }
  const [schema, table] = parts;
  if (schema !== undefined && table !== undefined) {
    const columns = ctx.index.columnsFor(schema, table);
    return { kind: 'star', pii: columns.size > 0, piiColumnNames: [...columns] };
  }
  return { kind: 'star', pii: false, piiColumnNames: [] };
}

function unqualifiedColumn(column: string, scope: Scope): ColumnRefClass {
  for (const relation of scope.all) {
    if (relation.piiColumns.has(column)) {
      return { kind: 'column', pii: true, columnName: column };
    }
  }
  return { kind: 'column', pii: false, columnName: column };
}
