import { type ParseResult, parse } from '@libpg-query/parser';
import { type PiiRule, validatePiiOracle } from './piiOracle.js';
import type { Policy } from './schema.js';

/**
 * SQL AST firewall — Phase 2a core validation (PLAN.md).
 *
 * The only module in `src/` that imports the Postgres parser (the real C
 * grammar compiled to WASM). Parses user SQL and returns a deterministic
 * verdict before anything reaches the cost preflight or the database:
 *
 * - exactly one statement; top-level `SelectStmt` only, or `ExplainStmt`
 *   wrapping one (for `explain_query`) — never `EXPLAIN ANALYZE`;
 * - no `INTO` clause, no locking reads, and no DML/DDL/utility statement
 *   nodes anywhere — including writable CTEs and subqueries;
 * - table references only from allowed schemas, never from denied tables;
 * - functions: the policy deny list plus a structural `pg_*` deny;
 *   schema-qualified names must reference allowed schemas;
 * - reports the enforced row limit (query LIMIT clamped by policy caps).
 *
 * Shape, schema, table, and function validation live here; PII-oracle
 * enforcement (`allow_filter`, projection expressions, CTE lineage) is
 * delegated to `./piiOracle.js` (Phase 2b), which operates on the parsed tree.
 *
 * Walk mechanics: the raw parse tree represents every node as a single-key
 * object `{ NodeType: data }`, so rules fire on the key wherever a node
 * appears — position-independent. Any key ending in `Stmt` that is not
 * `SelectStmt`/`ExplainStmt` is rejected, which fails closed for every
 * write/DDL/utility statement in the grammar (and for any added in future
 * Postgres releases).
 */

/** Machine-readable block reasons, used in audit records and metrics. */
export type FirewallRule =
  | 'parse_error'
  | 'empty_statement'
  | 'multiple_statements'
  | 'statement_not_allowed'
  | 'explain_analyze'
  | 'explain_query_not_select'
  | 'select_into'
  | 'locking_clause'
  | 'invalid_limit'
  | 'schema_not_allowed'
  | 'table_denied'
  | 'function_denied'
  | 'malformed_ast'
  | PiiRule;

export interface QueryVerdict {
  verdict: 'allow' | 'deny';
  /** Block reason code; set only when denied. */
  rule?: FirewallRule;
  /** Human-readable detail; set only when denied. */
  reason?: string;
  /** `schema.table` references seen (also collected before a deny). */
  tables: readonly string[];
  /** Enforced row cap for the executor; 0 when denied. */
  limit: number;
}

interface TypedNode {
  type: string;
  value: unknown;
}

interface WalkContext {
  policy: Policy;
  tables: Set<string>;
  /** CTE names visible at each nesting level (innermost last). */
  cteScopes: Set<string>[];
}

/**
 * Unqualified names resolve through the role's search_path, which
 * `db/init/01_roles.sql` pins to `public`. A policy that stops allowing
 * `public` therefore denies unqualified references instead of silently
 * re-targeting another schema.
 */
const DEFAULT_SCHEMA = 'public';

class FirewallDenial extends Error {
  readonly rule: FirewallRule;

  constructor(rule: FirewallRule, reason: string) {
    super(reason);
    this.name = 'FirewallDenial';
    this.rule = rule;
  }
}

export interface ValidateQueryOptions {
  /** Allow a top-level `ExplainStmt` wrapping a SELECT. Defaults to `true`. */
  allowExplain?: boolean;
}

/**
 * Parses `sql` and validates it against `policy`. Hostile input never
 * throws: parse errors, stacked statements, and every rule violation come
 * back as `deny` verdicts. Unexpected internal errors are re-thrown — a bug
 * must surface, not silently allow or deny.
 */
export async function validateQuery(
  sql: string,
  policy: Policy,
  options: ValidateQueryOptions = {},
): Promise<QueryVerdict> {
  const ctx: WalkContext = { policy, tables: new Set(), cteScopes: [] };

  let parsed: ParseResult;
  try {
    parsed = await parse(sql);
  } catch (error) {
    return denyVerdict('parse_error', describeError(error));
  }

  const stmts = parsed.stmts ?? [];
  if (stmts.length === 0) {
    return denyVerdict(
      'empty_statement',
      'no statement found (empty, whitespace, or comment-only input)',
    );
  }
  if (stmts.length > 1) {
    return denyVerdict(
      'multiple_statements',
      `${stmts.length} statements found; exactly one is allowed`,
    );
  }

  const first = stmts[0];
  const rawRoot = first?.stmt;
  const root = typedNode(rawRoot);
  if (root === undefined) {
    return denyVerdict('malformed_ast', 'statement node could not be identified');
  }
  if (root.type !== 'SelectStmt' && root.type !== 'ExplainStmt') {
    return denyVerdict(
      'statement_not_allowed',
      `'${root.type}' is not allowed; only SELECT (or EXPLAIN of a SELECT) is accepted`,
    );
  }
  if (root.type === 'ExplainStmt' && options.allowExplain === false) {
    return denyVerdict(
      'statement_not_allowed',
      'EXPLAIN statements are not accepted here; pass the SELECT query itself',
    );
  }

  try {
    walk(rawRoot, ctx);
    const pii = validatePiiOracle(extractSelectForPii(root), policy);
    if (!pii.ok) {
      return denyVerdict(
        pii.rule ?? 'pii_predicate_oracle',
        pii.reason ?? 'PII oracle violation',
        ctx.tables,
      );
    }
    return {
      verdict: 'allow',
      tables: [...ctx.tables].sort(),
      limit: extractLimit(root, policy),
    };
  } catch (error) {
    if (error instanceof FirewallDenial) {
      return denyVerdict(error.rule, error.message, ctx.tables);
    }
    throw error;
  }
}

/**
 * The SELECT subtree the PII validator analyzes: the root SELECT itself, or
 * the inner SELECT of an `ExplainStmt` (2a already guaranteed it is one).
 */
function extractSelectForPii(root: TypedNode): unknown {
  if (root.type === 'SelectStmt') {
    return root.value;
  }
  return typedNode(asRecord(root.value)?.query)?.value;
}

function denyVerdict(
  rule: FirewallRule,
  reason: string,
  tables: Iterable<string> = [],
): QueryVerdict {
  return { verdict: 'deny', rule, reason, tables: [...tables].sort(), limit: 0 };
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** The raw tree's nodes are single-key `{ NodeType: data }` objects. */
function typedNode(node: unknown): TypedNode | undefined {
  const record = asRecord(node);
  if (record === undefined) {
    return undefined;
  }
  const keys = Object.keys(record);
  if (keys.length !== 1) {
    return undefined;
  }
  const type = keys[0];
  return type === undefined ? undefined : { type, value: record[type] };
}

function walk(node: unknown, ctx: WalkContext): void {
  if (Array.isArray(node)) {
    for (const item of node) {
      walk(item, ctx);
    }
    return;
  }
  const record = asRecord(node);
  if (record === undefined) {
    return;
  }
  for (const [key, value] of Object.entries(record)) {
    walkEntry(key, value, ctx);
  }
}

/** Dispatches one `{ key: value }` AST entry to its rule check. */
function walkEntry(key: string, value: unknown, ctx: WalkContext): void {
  if (key === 'SelectStmt') {
    checkSelectStmt(value);
    walkSelectStmt(value, ctx);
  } else if (key === 'ExplainStmt') {
    checkExplainStmt(value);
    walk(value, ctx);
  } else if (key === 'RangeVar') {
    checkRangeVar(value, ctx);
    walk(value, ctx);
  } else if (key === 'FuncCall') {
    checkFuncCall(value, ctx);
    walk(value, ctx);
  } else if (key === 'ColumnRef') {
    checkColumnRef(value, ctx);
    walk(value, ctx);
  } else if (key.endsWith('Stmt')) {
    // Every other *Stmt node in the grammar is a write, DDL, or utility
    // statement (writable CTEs, DML subqueries, ...). Fail closed.
    throw new FirewallDenial(
      'statement_not_allowed',
      `'${key}' appears inside the statement; only SELECT (or EXPLAIN of a SELECT) is accepted`,
    );
  } else {
    walk(value, ctx);
  }
}

/**
 * Enters a SELECT's subtree with incremental CTE scoping. Each CTE body sees
 * its own name plus every preceding CTE name; the main query sees all of them.
 * Postgres does not let a CTE body reference a later-defined CTE — such a name
 * resolves to a base table — so a scope that made every CTE name visible up
 * front would let a denied table hide behind a later CTE of the same name.
 */
function walkSelectStmt(value: unknown, ctx: WalkContext): void {
  const stmt = asRecord(value);
  if (stmt === undefined) {
    walk(value, ctx);
    return;
  }
  const ctes = asRecord(stmt.withClause)?.ctes;
  if (!Array.isArray(ctes) || ctes.length === 0) {
    walk(value, ctx);
    return;
  }

  const scope = new Set<string>();
  ctx.cteScopes.push(scope);
  try {
    for (const cte of ctes) {
      const cteRec = asRecord(asRecord(cte)?.CommonTableExpr);
      const ctename = cteRec?.ctename;
      if (typeof ctename === 'string') {
        scope.add(ctename);
      }
      walk(cteRec?.ctequery, ctx);
    }
    // Main query body: every key except withClause (the CTEs were walked above
    // with their incremental scopes).
    for (const [key, entry] of Object.entries(stmt)) {
      if (key === 'withClause') {
        continue;
      }
      walkEntry(key, entry, ctx);
    }
  } finally {
    ctx.cteScopes.pop();
  }
}

function inCteScope(name: string, ctx: WalkContext): boolean {
  return ctx.cteScopes.some((scope) => scope.has(name));
}

function checkSelectStmt(value: unknown): void {
  const stmt = asRecord(value);
  if (stmt === undefined) {
    return;
  }
  if (stmt.intoClause !== undefined && stmt.intoClause !== null) {
    throw new FirewallDenial(
      'select_into',
      'SELECT ... INTO creates a table; only plain SELECT is allowed',
    );
  }
  const locking = stmt.lockingClause;
  if (Array.isArray(locking) && locking.length > 0) {
    throw new FirewallDenial(
      'locking_clause',
      'locking reads (FOR UPDATE / FOR SHARE / ...) are not allowed',
    );
  }
}

function checkExplainStmt(value: unknown): void {
  const explain = asRecord(value);
  if (explain === undefined) {
    return;
  }
  const options = explain.options;
  if (Array.isArray(options)) {
    for (const option of options) {
      const defElem = asRecord(asRecord(option)?.DefElem);
      const defname = defElem?.defname;
      if (typeof defname === 'string' && defname.toLowerCase() === 'analyze') {
        throw new FirewallDenial(
          'explain_analyze',
          'EXPLAIN ANALYZE executes the statement; only plain EXPLAIN is allowed',
        );
      }
    }
  }
  const queryType = typedNode(explain.query)?.type;
  if (queryType === undefined) {
    throw new FirewallDenial('malformed_ast', 'EXPLAIN without an identifiable query');
  }
  if (queryType !== 'SelectStmt') {
    throw new FirewallDenial(
      'explain_query_not_select',
      `EXPLAIN wraps '${queryType}'; only EXPLAIN of a SELECT is allowed`,
    );
  }
}

function checkRangeVar(value: unknown, ctx: WalkContext): void {
  const rangeVar = asRecord(value);
  const relname = rangeVar?.relname;
  if (rangeVar === undefined || typeof relname !== 'string') {
    return;
  }
  const schemaname = typeof rangeVar.schemaname === 'string' ? rangeVar.schemaname : undefined;
  // An in-scope CTE name is not a table reference. Unqualified names resolve
  // through search_path (see DEFAULT_SCHEMA).
  if (schemaname === undefined && inCteScope(relname, ctx)) {
    return;
  }
  const schema = schemaname ?? DEFAULT_SCHEMA;
  if (!ctx.policy.schemas.allowed.includes(schema)) {
    throw new FirewallDenial(
      'schema_not_allowed',
      `schema '${schema}' is not allowed (policy allows: ${ctx.policy.schemas.allowed.join(', ')})`,
    );
  }
  const denied = ctx.policy.tables.denied;
  if (denied.includes(relname) || denied.includes(`${schema}.${relname}`)) {
    throw new FirewallDenial('table_denied', `table '${schema}.${relname}' is denied by policy`);
  }
  ctx.tables.add(`${schema}.${relname}`);
}

function checkFuncCall(value: unknown, ctx: WalkContext): void {
  const funcCall = asRecord(value);
  const funcname = funcCall?.funcname;
  if (funcCall === undefined || !Array.isArray(funcname)) {
    return;
  }
  const parts: string[] = [];
  for (const part of funcname) {
    const sval = asRecord(asRecord(part)?.String)?.sval;
    if (typeof sval !== 'string') {
      throw new FirewallDenial('malformed_ast', 'function name part is not a string');
    }
    // Lowercased per PLAN Phase 2a: quoted-mixed-case names can never match
    // a real function, so folding is the safe direction.
    parts.push(sval.toLowerCase());
  }
  const firstName = parts[0];
  if (firstName === undefined || parts.length > 2) {
    throw new FirewallDenial(
      'malformed_ast',
      `function reference has ${parts.length} name parts; expected 1 or 2`,
    );
  }
  let name = parts.at(-1) ?? firstName;
  let schema = parts.length === 2 ? firstName : undefined;
  // A `COERCE_SQL_SYNTAX` call (e.g. `substring(... from ... for ...)`) carries
  // an auto-filled `pg_catalog` prefix that the grammar synthesizes — the user
  // never wrote a schema reference. Only an explicit call (or an unqualified
  // built-in) is subject to the schema rule.
  if (funcCall.funcformat === 'COERCE_SQL_SYNTAX' && schema === 'pg_catalog') {
    schema = undefined;
    name = parts[1] ?? name;
    if (typeof name !== 'string' || name === '') {
      throw new FirewallDenial('malformed_ast', 'function name part is not a string');
    }
  }

  // Structural deny: every pg_* function (pg_sleep, pg_read_file, ...).
  if (name.startsWith('pg_')) {
    throw new FirewallDenial(
      'function_denied',
      `function '${name}' is pg_catalog-reserved (structural pg_* deny)`,
    );
  }
  if (ctx.policy.functions.denied.includes(name)) {
    throw new FirewallDenial('function_denied', `function '${name}' is denied by policy`);
  }
  if (schema !== undefined && !ctx.policy.schemas.allowed.includes(schema)) {
    throw new FirewallDenial(
      'schema_not_allowed',
      `function schema '${schema}' is not allowed (policy allows: ${ctx.policy.schemas.allowed.join(', ')})`,
    );
  }
}

function checkColumnRef(value: unknown, ctx: WalkContext): void {
  const columnRef = asRecord(value);
  const fields = columnRef?.fields;
  if (!Array.isArray(fields) || fields.length < 3) {
    // 1–2 part references (column, table.column, alias.column) resolve
    // through the FROM clause, which checkRangeVar already polices.
    return;
  }
  const schemaPart = asRecord(asRecord(fields[0])?.String)?.sval;
  if (typeof schemaPart !== 'string') {
    return;
  }
  const schema = schemaPart.toLowerCase();
  if (!ctx.policy.schemas.allowed.includes(schema)) {
    throw new FirewallDenial(
      'schema_not_allowed',
      `column reference targets schema '${schema}', which is not allowed`,
    );
  }
}

function extractLimit(root: TypedNode, policy: Policy): number {
  const { default_row_limit, max_row_limit } = policy.limits;
  let selectData = asRecord(root.value);
  if (root.type === 'ExplainStmt') {
    const queryNode = typedNode(selectData?.query);
    if (queryNode?.type !== 'SelectStmt') {
      // checkExplainStmt rejects non-SELECT queries during the walk; this
      // branch is defensive only.
      return Math.min(default_row_limit, max_row_limit);
    }
    selectData = asRecord(queryNode.value);
  }
  const limitCount = selectData?.limitCount;
  if (limitCount === undefined || limitCount === null) {
    return Math.min(default_row_limit, max_row_limit);
  }
  const constant = constantInteger(limitCount);
  if (constant === undefined) {
    // LIMIT ALL (null constant) or a parameterized LIMIT: no static bound,
    // so the hard cap governs.
    return max_row_limit;
  }
  if (constant < 0) {
    throw new FirewallDenial('invalid_limit', `LIMIT ${constant} is negative`);
  }
  return Math.min(constant, max_row_limit);
}

function constantInteger(node: unknown): number | undefined {
  const aConst = asRecord(asRecord(node)?.A_Const);
  if (aConst === undefined || aConst.isnull === true) {
    return undefined;
  }
  const value = asRecord(aConst.ival)?.ival;
  return typeof value === 'number' && Number.isInteger(value) ? value : undefined;
}
