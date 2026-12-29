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
  /**
   * True only for relations introduced by a WITH clause. Subquery aliases are
   * derived too, but they must never be treated as CTEs when resolving a
   * nested `FROM <relname>` (otherwise an outer alias shadows a base table).
   */
  isCte: boolean;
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

/** One positional output column of a SELECT, for ordinal/alias resolution. */
interface OutputColumn {
  name: string;
  pii: boolean;
}

interface SelectOutcome {
  /** True when any output column carries PII (used to reject SubLinks). */
  producesPii: boolean;
  /** Names of output columns carrying PII (used for derived-relation lineage). */
  outputPiiColumns: Set<string>;
  /** Positional output columns (bare projections), for ordinal resolution. */
  outputColumns: OutputColumn[];
  /** True when the target list contains a star (ordinals are unresolvable). */
  hasStarProjection: boolean;
}

/** Output-name -> PII map plus star flag, used to validate ORDER/GROUP BY. */
interface OutputResolution {
  byName: Map<string, boolean>;
  hasStar: boolean;
  outputColumns: OutputColumn[];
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
    return {
      producesPii: false,
      outputPiiColumns: new Set(),
      outputColumns: [],
      hasStarProjection: false,
    };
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
      addRelation(
        scope,
        ctename,
        buildDerivedRelation(outcome, true, readStringArray(cteRec?.aliascolnames)),
      );
    }
  }

  processFrom(sel.fromClause, scope, ctx);

  const outcome = validateProjectionsAndPredicates(sel, scope, ctx);

  // Set operations: each branch is validated in full. A branch that carries
  // PII (bare projection or star) makes the combined result unmaskable — the
  // union's result columns do not reliably inherit a single base-table OID —
  // so the whole set operation is rejected. Non-PII set operations are allowed.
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
    if (
      larg.producesPii ||
      rarg.producesPii ||
      larg.outputPiiColumns.size > 0 ||
      rarg.outputPiiColumns.size > 0
    ) {
      throw new PiiRejection(
        'pii_projection_expression',
        'set-operation branches carry PII columns; the combined result cannot be masked by OID',
      );
    }
  }

  return outcome;
}

function derivedRelation(outcome: SelectOutcome, isCte: boolean): Relation {
  return {
    kind: 'derived',
    isCte,
    piiColumns: outcome.outputPiiColumns,
    hasPii: outcome.outputPiiColumns.size > 0,
  };
}

/** Reads a list of `{ String: { sval } }` name nodes (CTE/subquery colnames). */
function readStringArray(node: unknown): string[] {
  if (!Array.isArray(node)) {
    return [];
  }
  const out: string[] = [];
  for (const item of node) {
    const sval = asRecord(asRecord(item)?.String)?.sval;
    if (typeof sval === 'string') {
      out.push(sval);
    }
  }
  return out;
}

/**
 * Builds the derived relation for a CTE / subquery. When the query declares
 * column aliases (`WITH t(x) AS …`, `… AS sub(x, y)`), the inner output column
 * names are replaced positionally so lineage follows the new names. Star
 * projections cannot be enumerated without a catalog, so remapping is skipped
 * for them (name-based lineage still applies).
 */
function buildDerivedRelation(
  outcome: SelectOutcome,
  isCte: boolean,
  colnames: readonly string[],
): Relation {
  if (
    colnames.length > 0 &&
    !outcome.hasStarProjection &&
    outcome.outputColumns.length === colnames.length
  ) {
    const piiColumns = new Set<string>();
    outcome.outputColumns.forEach((column, index) => {
      const name = colnames[index] ?? column.name;
      if (column.pii) {
        piiColumns.add(name);
      }
    });
    return { kind: 'derived', isCte, piiColumns, hasPii: piiColumns.size > 0 };
  }
  return derivedRelation(outcome, isCte);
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
    if (join.isNatural === true) {
      rejectNaturalJoin(join, scope);
    }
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
    const aliasRec = asRecord(sub?.alias);
    const alias = aliasRec?.aliasname;
    const outcome = analyzeSelect(sub?.subquery, scope, ctx);
    if (typeof alias === 'string') {
      addRelation(
        scope,
        alias,
        buildDerivedRelation(outcome, false, readStringArray(aliasRec?.colnames)),
      );
    }
    // An aliasless subquery has no name to register, but analyzeSelect already
    // rejected any PII predicate/expression inside it.
    return;
  }
  if (record.RangeTableSample !== undefined) {
    const sample = asRecord(record.RangeTableSample);
    if (sample === undefined) {
      return;
    }
    processFromItem(sample.relation, scope, ctx);
    const finding = scanExpression(sample, scope, ctx, 'pii_predicate_oracle');
    if (finding !== null) {
      throw new PiiRejection(finding.rule, finding.reason);
    }
    return;
  }
  // RangeFunction (LATERAL …), JsonTable (JSON_TABLE) and RangeTableFunc
  // (XMLTABLE) yield synthetic output columns with no catalog OID, so the
  // redactor cannot mask them; any PII flowing into their input expressions is
  // unmaskable. Reject it (no output relation is registered).
  if (
    record.RangeFunction !== undefined ||
    record.JsonTable !== undefined ||
    record.RangeTableFunc !== undefined
  ) {
    const finding = scanExpression(item, scope, ctx, 'pii_projection_expression');
    if (finding !== null) {
      throw new PiiRejection(finding.rule, finding.reason);
    }
    return;
  }
  // Any other FROM item introduces no base-table PII columns.
}

/**
 * NATURAL JOIN implicitly equates every same-named column of the two operands.
 * If either operand carries PII, that implicit equality is a filter oracle, so
 * the join is rejected. The participating relations are collected from the
 * operand from-items (not a before/after scope diff), so CTE relations that
 * were pre-registered are still caught.
 */
function rejectNaturalJoin(join: Record<string, unknown>, scope: Scope): void {
  const keys = collectFromItemKeys(join.larg).concat(collectFromItemKeys(join.rarg));
  for (const key of keys) {
    const relation = scope.relations.get(key);
    if (relation?.hasPii) {
      throw new PiiRejection(
        'pii_predicate_oracle',
        `NATURAL JOIN operand '${key}' carries PII; implicit same-name column equality is an oracle`,
      );
    }
  }
}

/** Relation keys (table name and/or alias) introduced by a FROM item. */
function collectFromItemKeys(item: unknown): string[] {
  const record = asRecord(item);
  if (record === undefined) {
    return [];
  }
  if (record.RangeVar !== undefined) {
    const rv = asRecord(record.RangeVar);
    const keys: string[] = [];
    const relname = rv?.relname;
    const alias = asRecord(rv?.alias)?.aliasname;
    if (typeof relname === 'string') {
      keys.push(relname);
    }
    if (typeof alias === 'string') {
      keys.push(alias);
    }
    return keys;
  }
  if (record.JoinExpr !== undefined) {
    const join = asRecord(record.JoinExpr);
    return collectFromItemKeys(join?.larg).concat(collectFromItemKeys(join?.rarg));
  }
  if (record.RangeSubselect !== undefined) {
    const alias = asRecord(asRecord(record.RangeSubselect)?.alias)?.aliasname;
    return typeof alias === 'string' ? [alias] : [];
  }
  return [];
}

function registerRangeVar(rangeVar: unknown, scope: Scope, ctx: Ctx): void {
  const rv = asRecord(rangeVar);
  const relname = rv?.relname;
  if (rv === undefined || typeof relname !== 'string') {
    return;
  }
  const alias = asRecord(rv.alias)?.aliasname;
  const key = typeof alias === 'string' ? alias : relname;
  const schemaname = typeof rv.schemaname === 'string' ? rv.schemaname : undefined;

  // An unqualified name may reference a CTE defined in an enclosing scope. A
  // schema-qualified name (public.users) always resolves to the base table —
  // CTE names are never schema-qualified — and an outer subquery alias inherited
  // into this scope must NOT shadow this FROM item's base table.
  if (schemaname === undefined) {
    const existing = scope.relations.get(relname);
    if (existing !== undefined && existing.kind === 'derived' && existing.isCte) {
      if (typeof alias === 'string' && alias !== relname) {
        addRelation(scope, alias, existing);
      }
      return;
    }
  }

  const schema = schemaname ?? DEFAULT_SCHEMA;
  const piiColumns = ctx.index.columnsFor(schema, relname);
  addRelation(scope, key, { kind: 'base', isCte: false, piiColumns, hasPii: piiColumns.size > 0 });
}

// --- clause validation ------------------------------------------------------

function validateProjectionsAndPredicates(
  sel: Record<string, unknown>,
  scope: Scope,
  ctx: Ctx,
): SelectOutcome {
  const outputPiiColumns = new Set<string>();
  const outputColumns: OutputColumn[] = [];
  let producesPii = false;
  let hasStarProjection = false;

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
      if (res.star) {
        hasStarProjection = true;
      }
      if (res.column !== undefined) {
        outputColumns.push(res.column);
      }
    }
  }

  // Output aliases and ordinals in ORDER BY / GROUP BY resolve against the
  // target list, so they need the projection context (a bare `rejectPredicate`
  // would miss `ORDER BY <alias-of-pii>` and `ORDER BY <ordinal-of-pii>`).
  const resolution: OutputResolution = {
    byName: new Map(outputColumns.map((column) => [column.name, column.pii])),
    hasStar: hasStarProjection,
    outputColumns,
  };

  rejectPredicate(sel.whereClause, scope, ctx);
  rejectPredicate(sel.havingClause, scope, ctx);
  rejectSortGroupClause(sel.groupClause, resolution, scope, ctx);
  rejectSortGroupClause(sel.sortClause, resolution, scope, ctx);
  rejectPredicate(sel.distinctClause, scope, ctx);
  rejectPredicate(sel.windowClause, scope, ctx);
  // LIMIT / OFFSET accept subqueries; a PII reference there is an oracle too.
  rejectPredicate(sel.limitCount, scope, ctx);
  rejectPredicate(sel.limitOffset, scope, ctx);

  // VALUES rows are a projection context: PII inside them is tableID-0.
  const valuesFinding = scanExpression(sel.valuesLists, scope, ctx, 'pii_projection_expression');
  if (valuesFinding !== null) {
    throw new PiiRejection(valuesFinding.rule, valuesFinding.reason);
  }

  return { producesPii, outputPiiColumns, outputColumns, hasStarProjection };
}

function validateProjectionTarget(
  target: unknown,
  scope: Scope,
  ctx: Ctx,
): { pii: boolean; outputPiiNames: string[]; star: boolean; column?: OutputColumn } {
  // The target list wraps each entry as `{ ResTarget: { val, name?, location } }`.
  const res = asRecord(asRecord(target)?.ResTarget) ?? asRecord(target);
  if (res === undefined) {
    return { pii: false, outputPiiNames: [], star: false };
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
      return {
        pii: false,
        outputPiiNames: [],
        star: false,
        column: { name: alias ?? '', pii: false },
      };
    }
    if (classified.kind === 'star') {
      return {
        pii: classified.pii,
        outputPiiNames: classified.piiColumnNames ?? [],
        star: true,
      };
    }
    const columnName = classified.columnName ?? '';
    return {
      pii: classified.pii,
      outputPiiNames: classified.pii && columnName !== '' ? [alias ?? columnName] : [],
      star: false,
      column: { name: alias ?? columnName, pii: classified.pii },
    };
  }

  // Any other projection value is an expression (tableID 0): PII inside it is
  // not maskable, so reject.
  const finding = scanExpression(val, scope, ctx, 'pii_projection_expression');
  if (finding !== null) {
    throw new PiiRejection(finding.rule, finding.reason);
  }
  return { pii: false, outputPiiNames: [], star: false, column: { name: alias ?? '', pii: false } };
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

/**
 * Validates ORDER BY / GROUP BY with projection context: integer ordinals
 * resolve against the target list, and unqualified names that match an output
 * alias take that column's PII-ness. Everything else (base columns, sublinks,
 * expressions, GROUPING SETS / ROLLUP / CUBE contents) falls back to the
 * standard scope scan.
 */
function rejectSortGroupClause(
  clause: unknown,
  resolution: OutputResolution,
  scope: Scope,
  ctx: Ctx,
): void {
  const finding = scanSortGroup(clause, resolution, scope, ctx);
  if (finding !== null) {
    throw new PiiRejection(finding.rule, finding.reason);
  }
}

function scanSortGroup(
  node: unknown,
  resolution: OutputResolution,
  scope: Scope,
  ctx: Ctx,
): PiiFinding | null {
  if (Array.isArray(node)) {
    for (const item of node) {
      const finding = scanSortGroup(item, resolution, scope, ctx);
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
    if (key === 'A_Const') {
      const finding = checkOrdinal(value, resolution);
      if (finding !== null) {
        return finding;
      }
      continue;
    }
    if (key === 'ColumnRef') {
      const finding = checkSortGroupColumnRef(value, resolution, scope, ctx);
      if (finding !== null) {
        return finding;
      }
      continue;
    }
    if (key === 'SubLink') {
      const finding = checkSubLink(value, scope, ctx, 'pii_predicate_oracle');
      if (finding !== null) {
        return finding;
      }
      continue;
    }
    const finding = scanSortGroup(value, resolution, scope, ctx);
    if (finding !== null) {
      return finding;
    }
  }
  return null;
}

/** An integer constant in ORDER/GROUP BY is an ordinal into the target list. */
function checkOrdinal(aConst: unknown, resolution: OutputResolution): PiiFinding | null {
  const ival = asRecord(asRecord(aConst)?.ival)?.ival;
  if (typeof ival !== 'number' || !Number.isInteger(ival) || ival < 1) {
    return null;
  }
  if (resolution.hasStar) {
    return {
      rule: 'pii_predicate_oracle',
      reason: `ordinal ORDER/GROUP BY ${ival} is unresolvable over a star projection`,
    };
  }
  const column = resolution.outputColumns[ival - 1];
  if (column === undefined) {
    // Out of range: PostgreSQL errors at execution; no PII column is named.
    return null;
  }
  if (column.pii) {
    return {
      rule: 'pii_predicate_oracle',
      reason: `ordinal ORDER/GROUP BY ${ival} references PII column '${column.name}'`,
    };
  }
  return null;
}

/**
 * Resolves a sort/group ColumnRef: a single-field name matching an output
 * alias takes that column's PII-ness (Postgres resolves ORDER BY against the
 * select-list names first); anything else falls back to the scope scan.
 */
function checkSortGroupColumnRef(
  columnRef: unknown,
  resolution: OutputResolution,
  scope: Scope,
  ctx: Ctx,
): PiiFinding | null {
  const fields = asRecord(columnRef)?.fields;
  if (Array.isArray(fields) && fields.length === 1) {
    const sval = asRecord(asRecord(fields[0])?.String)?.sval;
    if (typeof sval === 'string' && resolution.byName.has(sval)) {
      if (resolution.byName.get(sval)) {
        return {
          rule: 'pii_predicate_oracle',
          reason: `column '${sval}' is PII (allow_filter: false)`,
        };
      }
      return null;
    }
  }
  return checkColumnRef(columnRef, scope, ctx, 'pii_predicate_oracle');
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
  if (!classified.pii) {
    return null;
  }
  if (classified.kind === 'wholerow') {
    return { rule, reason: 'whole-row reference to a PII-bearing relation' };
  }
  // A star reached through an expression (e.g. `count(u.*)`) is not a maskable
  // bare projection; bare top-level stars are handled by the projection pass.
  if (classified.kind === 'star') {
    return { rule, reason: 'star reference to a PII-bearing relation inside an expression' };
  }
  return { rule, reason: `column '${classified.columnName ?? '?'}' is PII (allow_filter: false)` };
}

function checkSubLink(subLink: unknown, scope: Scope, ctx: Ctx, rule: PiiRule): PiiFinding | null {
  const rec = asRecord(subLink);
  if (rec === undefined) {
    return null;
  }
  // The left-hand side of `IN (SELECT …)` / `= ANY (SELECT …)` lives in
  // testexpr; a PII column there is a predicate oracle.
  const testFinding = scanExpression(rec.testexpr, scope, ctx, rule);
  if (testFinding !== null) {
    return testFinding;
  }
  const subselect = rec.subselect;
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
