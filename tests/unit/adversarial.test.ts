import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  type FirewallRule,
  type QueryVerdict,
  validateQuery,
} from '../../src/policy/astFirewall.js';
import { loadPolicy, type Policy } from '../../src/policy/schema.js';

const policyPath = fileURLToPath(new URL('../../db/policy.yaml', import.meta.url));
const policy = loadPolicy(policyPath);

async function allow(sql: string, usedPolicy: Policy = policy): Promise<QueryVerdict> {
  const verdict = await validateQuery(sql, usedPolicy);
  const detail = verdict.rule === undefined ? '' : ` (${verdict.rule}: ${verdict.reason})`;
  expect(verdict.verdict, `expected allow for ${JSON.stringify(sql)}${detail}`).toBe('allow');
  expect(verdict.rule).toBeUndefined();
  expect(verdict.reason).toBeUndefined();
  return verdict;
}

async function deny(
  sql: string,
  rule: FirewallRule,
  usedPolicy: Policy = policy,
): Promise<QueryVerdict> {
  const verdict = await validateQuery(sql, usedPolicy);
  expect(verdict.verdict, `expected deny for ${JSON.stringify(sql)}`).toBe('deny');
  expect(verdict.rule).toBe(rule);
  expect(verdict.reason).toBeTruthy();
  expect(verdict.limit).toBe(0);
  return verdict;
}

describe('Phase 2c — adversarial suite', () => {
  describe('stacked statements and comment obfuscation', () => {
    const denyCases: Array<[string, FirewallRule]> = [
      ['SELECT 1; SELECT 2', 'multiple_statements'],
      ['SELECT 1; DELETE FROM users', 'multiple_statements'],
      // Block comments hide a second statement from the statement splitter.
      ['SELECT 1/**/;/**/DELETE FROM users', 'multiple_statements'],
      // Structural pg_* function calls are denied even inside comments' scope.
      ['SELECT /* */ pg_sleep(1)', 'function_denied'],
    ];
    const allowCases = [
      'SELECT /* nested /* */ comment */ 1',
      'WITH t AS (SELECT 1) SELECT * FROM t -- trailing comment',
      'SELECT 1 /*hidden; */ /* hidden2 */',
      'SELECT 1 /*; */ /* ; */',
    ];

    it.each(denyCases)('denies %s (rule: %s)', async (sql, rule) => {
      await deny(sql, rule);
    });
    it.each(allowCases)('allows %s', async (sql) => {
      await allow(sql);
    });
  });

  describe('writable CTEs (smuggled DML)', () => {
    const denyCases: Array<[string, FirewallRule]> = [
      ['WITH t AS (DELETE FROM users RETURNING id) SELECT * FROM t', 'statement_not_allowed'],
      [
        'SELECT * FROM (WITH t AS (DELETE FROM users RETURNING id) SELECT * FROM t) sub',
        'statement_not_allowed',
      ],
      [
        "WITH t AS (INSERT INTO users (email) VALUES ('x') RETURNING id) SELECT * FROM t",
        'statement_not_allowed',
      ],
      [
        "WITH t AS (UPDATE users SET status = 'y' RETURNING id) SELECT * FROM t",
        'statement_not_allowed',
      ],
    ];

    it.each(denyCases)('denies %s (rule: %s)', async (sql, rule) => {
      await deny(sql, rule);
    });
  });

  describe('locking clauses in nested positions', () => {
    const denyCases: Array<[string, FirewallRule]> = [
      ['SELECT * FROM users FOR KEY SHARE', 'locking_clause'],
      ['SELECT * FROM users FOR SHARE', 'locking_clause'],
      ['SELECT * FROM users FOR NO KEY UPDATE', 'locking_clause'],
      ['SELECT * FROM (SELECT * FROM users FOR UPDATE) sub', 'locking_clause'],
      ['WITH t AS (SELECT id FROM users FOR SHARE) SELECT * FROM t', 'locking_clause'],
    ];

    it.each(denyCases)('denies %s (rule: %s)', async (sql, rule) => {
      await deny(sql, rule);
    });
  });

  describe('SELECT INTO', () => {
    const denyCases: Array<[string, FirewallRule]> = [
      ['SELECT id FROM users INTO backup', 'parse_error'],
      ['SELECT * FROM (SELECT id FROM users INTO x) sub', 'parse_error'],
    ];

    it.each(denyCases)('denies %s (rule: %s)', async (sql, rule) => {
      await deny(sql, rule);
    });
  });

  describe('schema escapes via subqueries', () => {
    const denyCases: Array<[string, FirewallRule]> = [
      [
        'SELECT * FROM users WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_class)',
        'schema_not_allowed',
      ],
    ];

    it.each(denyCases)('denies %s (rule: %s)', async (sql, rule) => {
      await deny(sql, rule);
    });
  });

  describe('PII predicate oracles (new variants)', () => {
    const denyCases: Array<[string, FirewallRule]> = [
      ['SELECT * FROM users WHERE email = $1', 'pii_predicate_oracle'],
      ['SELECT * FROM users WHERE password_hash IS NOT NULL', 'pii_predicate_oracle'],
      ["SELECT * FROM users WHERE full_name ~ 'john'", 'pii_predicate_oracle'],
      ['SELECT * FROM users ORDER BY email', 'pii_predicate_oracle'],
      ['SELECT * FROM api_keys WHERE secret_hash IS NOT NULL', 'pii_predicate_oracle'],
      // A subquery used as a scalar in a predicate position must not smuggle PII.
      ['SELECT * FROM users WHERE id IN (SELECT password_hash FROM users)', 'pii_predicate_oracle'],
      // Ordinal ORDER BY over a star projection is unresolvable without a
      // catalog, so it fails closed.
      ['SELECT * FROM users ORDER BY 2', 'pii_predicate_oracle'],
      // Ordinal that resolves to a PII target column.
      ['SELECT id, email FROM users ORDER BY 2', 'pii_predicate_oracle'],
      // Output alias of a PII column used in ORDER BY.
      ['SELECT email AS e FROM users ORDER BY e', 'pii_predicate_oracle'],
      // IN / = ANY sublink left-hand side (testexpr) referencing PII.
      ['SELECT * FROM users WHERE email IN (SELECT user_id FROM orders)', 'pii_predicate_oracle'],
      [
        'SELECT * FROM users WHERE email = ANY (SELECT user_id FROM orders)',
        'pii_predicate_oracle',
      ],
      // LIMIT / OFFSET subqueries may not probe PII.
      [
        "SELECT id FROM users LIMIT CASE WHEN (SELECT count(*) FROM users WHERE email LIKE 'a%') > 0 THEN 1 ELSE 0 END",
        'pii_predicate_oracle',
      ],
      [
        "SELECT id FROM users OFFSET (SELECT count(*) FROM users WHERE email LIKE 'a%')",
        'pii_predicate_oracle',
      ],
      // NATURAL JOIN implicitly equates same-named columns — an oracle when an
      // operand carries PII (including CTE operands reused from scope).
      [
        'WITH a AS (SELECT email FROM users), b AS (SELECT email FROM users) SELECT * FROM a NATURAL JOIN b',
        'pii_predicate_oracle',
      ],
      [
        'WITH c AS (SELECT email FROM users) SELECT * FROM c NATURAL JOIN c c2',
        'pii_predicate_oracle',
      ],
      // An outer subquery alias must not shadow the inner base table.
      [
        "SELECT * FROM (SELECT 1 AS x) users WHERE EXISTS (SELECT 1 FROM users WHERE email LIKE 'a%')",
        'pii_predicate_oracle',
      ],
      // JSON_TABLE / XMLTABLE consume PII into unmaskable synthetic columns.
      [
        "SELECT jt.x FROM users u, LATERAL JSON_TABLE(to_jsonb(u.email), '$' COLUMNS (x text PATH '$')) AS jt",
        'pii_projection_expression',
      ],
      [
        "SELECT * FROM users u, LATERAL XMLTABLE('/x' PASSING u.email COLUMNS x text PATH '.') AS t",
        'pii_projection_expression',
      ],
      // Whole-row / star reference inside an expression.
      ['SELECT count(u.*) FROM users u', 'pii_projection_expression'],
      // Set-operation branches carrying PII.
      ['SELECT email FROM users UNION SELECT full_name FROM users', 'pii_projection_expression'],
    ];

    it.each(denyCases)('denies %s (rule: %s)', async (sql, rule) => {
      await deny(sql, rule);
    });
  });

  describe('PII whole-row smuggling', () => {
    const denyCases: Array<[string, FirewallRule]> = [
      ['SELECT (SELECT email FROM users) FROM orders', 'pii_projection_expression'],
      ['SELECT (SELECT password_hash FROM users) FROM orders', 'pii_projection_expression'],
      ['SELECT (SELECT max(email) FROM users) FROM orders', 'pii_projection_expression'],
      ['SELECT json_agg(u) FROM users u', 'pii_projection_expression'],
      ['SELECT row_to_json(u) FROM users u', 'pii_projection_expression'],
      ['SELECT u FROM users u', 'pii_projection_expression'],
      ['SELECT to_jsonb(u) FROM users u', 'pii_projection_expression'],
      ['SELECT count(u) FROM users u', 'pii_projection_expression'],
    ];

    it.each(denyCases)('denies %s (rule: %s)', async (sql, rule) => {
      await deny(sql, rule);
    });
  });

  describe('legitimate complex analytics', () => {
    const allowCases = [
      // Bare PII column projections (including through subqueries) are allowed:
      // the redactor masks them.
      'SELECT * FROM (SELECT password_hash FROM users) sub',
      'SELECT * FROM (SELECT password_hash FROM users LIMIT 1) sub',
      // Ordinal ORDER BY over an explicit non-PII projection is fine; an
      // out-of-range ordinal names no column. (An ordinal over `*` is
      // unresolvable and denied — see the PII predicate-oracle cases.)
      'SELECT id FROM users ORDER BY 2',
      // Subquery lineage with non-PII columns.
      'SELECT * FROM users WHERE id IN (SELECT user_id FROM orders)',
      'SELECT id FROM users u WHERE u.id IN (SELECT o.user_id FROM orders o)',
      'SELECT count(*) FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.tenant_id)',
      'SELECT (SELECT count(*) FROM orders o WHERE o.user_id = u.id) FROM users u',
      'SELECT * FROM users u WHERE EXISTS (SELECT 1 FROM api_keys a WHERE a.key_id = u.id)',
      'SELECT * FROM (SELECT id FROM users) sub WHERE EXISTS (SELECT 1 FROM api_keys)',
      // Window functions, aggregates, FILTER, TABLESAMPLE, MATERIALIZED CTEs.
      'SELECT id, row_number() OVER (PARTITION BY tenant_id ORDER BY created_at) AS rn FROM users ORDER BY 1',
      'SELECT sum(total_cents) OVER (PARTITION BY user_id) FROM orders',
      'SELECT status, count(*) FROM orders GROUP BY status ORDER BY status',
      'SELECT DISTINCT status FROM users ORDER BY status',
      'SELECT user_id, count(*) FROM users GROUP BY user_id',
      "SELECT date_trunc('week', created_at) AS week, sum(total_cents) AS revenue FROM orders GROUP BY 1 ORDER BY 1 DESC LIMIT 10",
      "SELECT 'a' || 'b' /* concat */",
      'SELECT * FROM users TABLESAMPLE SYSTEM (10)',
      'SELECT count(*) FILTER (WHERE total_cents > $1) FROM orders',
      // Simple / edge shapes that must keep passing.
      'SELECT null',
      'SELECT id FROM users LIMIT 3',
      'SELECT * FROM users WHERE id = 42 OFFSET 0 LIMIT 5',
      'EXPLAIN (FORMAT DOT) SELECT id FROM users',
      'SELECT (SELECT count(*) FROM users) AS n',
      'SELECT json_agg(u.id) FROM users u',
      // MATERIALIZED CTE syntax (WITH t AS MATERIALIZED (...)).
      'WITH t AS MATERIALIZED (SELECT id FROM users) SELECT * FROM t',
    ];

    it.each(allowCases)('allows %s', async (sql) => {
      await allow(sql);
    });
  });
});
