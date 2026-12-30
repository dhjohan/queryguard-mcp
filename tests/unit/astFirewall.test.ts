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

describe('statement shape', () => {
  const allowedShapes = [
    'SELECT 1',
    'SELECT id, email FROM users WHERE tenant_id = 42',
    'SELECT * FROM users',
    'SELECT count(*) FROM orders o JOIN users u ON u.id = o.user_id GROUP BY u.tenant_id HAVING count(*) > 2',
    'WITH t AS (SELECT id FROM users) SELECT * FROM t',
    'WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t WHERE n < 5) SELECT * FROM t',
    'WITH a AS (SELECT 1), b AS (SELECT * FROM a) SELECT * FROM b',
    'SELECT * FROM (SELECT id FROM users) sub',
    'SELECT * FROM (WITH t AS (SELECT 1) SELECT * FROM t) sub',
    'SELECT id FROM users UNION SELECT user_id FROM orders',
    'SELECT id FROM users EXCEPT SELECT user_id FROM orders',
    'VALUES (1, $1), (2, $2)',
    'SELECT $1::text',
    'SELECT * FROM users WHERE id IN (SELECT user_id FROM orders)',
    'SELECT EXISTS (SELECT 1 FROM orders)',
    'SELECT ARRAY(SELECT id FROM orders)',
    'SELECT (SELECT count(*) FROM orders) AS n',
    'SELECT row_number() OVER (PARTITION BY tenant_id ORDER BY created_at) FROM orders',
    'SELECT now()',
    'SELECT * FROM ONLY users',
    'TABLE users',
    'SELECT * FROM users u JOIN LATERAL (SELECT 1) l ON true',
    'SELECT * FROM users AS u',
    'SELECT * FROM public.users',
    'SELECT * FROM orders WHERE total_cents > 100 ORDER BY created_at DESC LIMIT 50 OFFSET 10',
    'SELECT * FROM orders FETCH FIRST 10 ROWS ONLY',
    'SELECT * FROM users TABLESAMPLE SYSTEM (10)',
    'SELECT jsonb_build_object($1, $2)',
    'SELECT * FROM tenants t1, tenants t2',
    'SELECT 1;',
    'SELECT 1;;',
    '  SELECT 1  ',
    // Non-PII predicates pass the shape firewall. PII-oracle enforcement is
    // covered in piiOracle.test.ts (Phase 2b).
    'SELECT * FROM users WHERE id = ANY($1)',
    'SELECT * FROM users WHERE status = $1',
  ];

  it.each(allowedShapes)('allows %s', async (sql) => {
    await allow(sql);
  });

  const deniedShapes: Array<[string, FirewallRule]> = [
    ['INSERT INTO tenants (name) VALUES ($1)', 'statement_not_allowed'],
    ['UPDATE users SET status = $1', 'statement_not_allowed'],
    ['DELETE FROM users', 'statement_not_allowed'],
    ['MERGE INTO users USING tenants ON TRUE WHEN MATCHED THEN DELETE', 'statement_not_allowed'],
    // COPY ... TO $1 is a syntax error in the raw grammar; the literal form
    // parses and must be rejected by the statement allowlist.
    ['COPY users TO $1', 'parse_error'],
    ["COPY users TO 'file.csv'", 'statement_not_allowed'],
    ['DROP TABLE payments', 'statement_not_allowed'],
    ['CREATE TABLE x (id int)', 'statement_not_allowed'],
    ['ALTER TABLE users ADD COLUMN x int', 'statement_not_allowed'],
    ['TRUNCATE users', 'statement_not_allowed'],
    ['SET statement_timeout = 0', 'statement_not_allowed'],
    ['SHOW statement_timeout', 'statement_not_allowed'],
    ['BEGIN', 'statement_not_allowed'],
    ['VACUUM', 'statement_not_allowed'],
    ['GRANT SELECT ON users TO PUBLIC', 'statement_not_allowed'],
    ['DO $$ BEGIN END $$', 'statement_not_allowed'],
    ['SELECT 1; SELECT 2', 'multiple_statements'],
    ['SELECT 1; SELECT 2; SELECT 3', 'multiple_statements'],
    ['', 'parse_error'],
    ['-- just a comment', 'empty_statement'],
    ['/* block comment */', 'empty_statement'],
    ['SELECT * INTO backup FROM users', 'select_into'],
    ['SELECT 1 INTO x', 'select_into'],
    ['SELECT id FROM users FOR UPDATE', 'locking_clause'],
    ['SELECT id FROM users FOR SHARE', 'locking_clause'],
    ['SELECT * FROM users FOR NO KEY UPDATE', 'locking_clause'],
    ['SELECT * FROM (SELECT id FROM users FOR UPDATE) sub', 'locking_clause'],
    ['WITH t AS (DELETE FROM users RETURNING id) SELECT * FROM t', 'statement_not_allowed'],
    [
      'WITH t AS (INSERT INTO tenants (name) VALUES ($1) RETURNING id) SELECT * FROM t',
      'statement_not_allowed',
    ],
    [
      'WITH t AS (UPDATE users SET status = $1 RETURNING id) SELECT * FROM t',
      'statement_not_allowed',
    ],
    ['EXPLAIN ANALYZE SELECT 1', 'explain_analyze'],
    ['EXPLAIN (ANALYZE, BUFFERS) SELECT 1', 'explain_analyze'],
    ['EXPLAIN INSERT INTO tenants (name) VALUES ($1)', 'explain_query_not_select'],
  ];

  it.each(deniedShapes)('denies %s', async (sql, rule) => {
    await deny(sql, rule);
  });
});

describe('EXPLAIN handling', () => {
  it('allows plain EXPLAIN and EXPLAIN (FORMAT JSON) of a SELECT', async () => {
    await allow('EXPLAIN SELECT id FROM users');
    await allow('EXPLAIN (FORMAT JSON) SELECT id FROM users');
  });

  it('denies top-level EXPLAIN when allowExplain is false', async () => {
    const verdict = await validateQuery('EXPLAIN SELECT id FROM users', policy, {
      allowExplain: false,
    });
    expect(verdict.verdict).toBe('deny');
    expect(verdict.rule).toBe('statement_not_allowed');
  });
});

describe('schema and table references', () => {
  const deniedRefs: Array<[string, FirewallRule]> = [
    ['SELECT * FROM information_schema.tables', 'schema_not_allowed'],
    ['SELECT * FROM pg_catalog.pg_class', 'schema_not_allowed'],
    ['SELECT * FROM pg_temp.foo', 'schema_not_allowed'],
    ['SELECT * FROM users u JOIN pg_catalog.pg_class c ON true', 'schema_not_allowed'],
    ['SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class)', 'schema_not_allowed'],
    ['SELECT * FROM (SELECT * FROM information_schema.tables) sub', 'schema_not_allowed'],
    // Three-part column reference without a FROM clause.
    ['SELECT information_schema.tables.tableoid', 'schema_not_allowed'],
    // A schema-qualified call to an allowed function still trips the schema
    // rule (current_setting itself is now denied at the function layer).
    ['SELECT pg_catalog.now()', 'schema_not_allowed'],
  ];

  it.each(deniedRefs)('denies %s', async (sql, rule) => {
    await deny(sql, rule);
  });

  it('collects referenced tables as schema.table', async () => {
    const verdict = await allow('SELECT o.id FROM orders o JOIN users u ON u.id = o.user_id');
    expect(verdict.tables).toEqual(['public.orders', 'public.users']);
  });

  it('does not collect CTE names as tables', async () => {
    const verdict = await allow('WITH t AS (SELECT id FROM users) SELECT * FROM t');
    expect(verdict.tables).toEqual(['public.users']);
  });

  it('collects tables from subqueries', async () => {
    const verdict = await allow('SELECT * FROM (SELECT id FROM orders) sub JOIN users ON true');
    expect(verdict.tables).toEqual(['public.orders', 'public.users']);
  });

  it('denies tables listed in policy.tables.denied', async () => {
    const strict: Policy = { ...policy, tables: { denied: ['audit_events'] } };
    const verdict = await deny('SELECT * FROM audit_events', 'table_denied', strict);
    expect(verdict.tables).toEqual([]);
  });

  it('denies schema-qualified denied tables too', async () => {
    const strict: Policy = { ...policy, tables: { denied: ['public.audit_events'] } };
    await deny('SELECT * FROM audit_events', 'table_denied', strict);
  });

  it('does not let a later CTE name shadow a denied base table (forward reference)', async () => {
    const strict: Policy = { ...policy, tables: { denied: ['audit_events'] } };
    // `audit_events` is referenced inside the first CTE's body, before a CTE
    // named `audit_events` is defined. Postgres resolves that forward
    // reference to the base table, so the deny must still fire.
    await deny(
      'WITH t AS (SELECT * FROM audit_events), audit_events AS (SELECT 1) SELECT * FROM t',
      'table_denied',
      strict,
    );
  });

  it('still allows a CTE that legitimately shares a denied table name', async () => {
    const strict: Policy = { ...policy, tables: { denied: ['audit_events'] } };
    // The CTE shadows the base table for unqualified references, so no
    // base-table access occurs and the deny does not apply.
    await allow('WITH audit_events AS (SELECT 1 AS id) SELECT * FROM audit_events', strict);
    await allow(
      'WITH audit_events AS (SELECT 1 AS id), t AS (SELECT * FROM audit_events) SELECT * FROM t',
      strict,
    );
  });
});

describe('function rules', () => {
  const deniedFunctions: Array<[string, FirewallRule]> = [
    ['SELECT pg_sleep(10)', 'function_denied'],
    ['SELECT pg_catalog.pg_sleep(10)', 'function_denied'],
    // Quoted mixed-case must not dodge the structural pg_* deny.
    ['SELECT "PG_SLEEP"(1)', 'function_denied'],
    ['SELECT * FROM pg_sleep(1)', 'function_denied'],
    ["SELECT set_config('statement_timeout', '0', false)", 'function_denied'],
    ["SELECT nextval('users_id_seq')", 'function_denied'],
    ["SELECT lo_import('/etc/passwd')", 'function_denied'],
    ["SELECT lo_export(1, '/tmp/x')", 'function_denied'],
    ["SELECT dblink('host=/tmp', 'SELECT 1')", 'function_denied'],
    // Settings disclosure and XML result exfiltration: the *_to_xml family
    // renders results as a single XML value (bypassing OID masking), and
    // current_setting reads arbitrary session settings.
    ["SELECT current_setting('server_version')", 'function_denied'],
    ['SELECT pg_catalog.current_setting($1)', 'function_denied'],
    ["SELECT query_to_xml('SELECT 1', true, true, true, true, '')", 'function_denied'],
    ["SELECT query_to_xmlschema('SELECT 1', true, true, true, true, '')", 'function_denied'],
    [
      "SELECT query_to_xml_and_xmlschema('SELECT 1', true, true, true, true, '')",
      'function_denied',
    ],
    ["SELECT table_to_xml('users', true, true, true, true, '')", 'function_denied'],
    ["SELECT table_to_xmlschema('users', true, true, true, true, '')", 'function_denied'],
    ["SELECT table_to_xml_and_xmlschema('users', true, true, true, true, '')", 'function_denied'],
    ["SELECT cursor_to_xml('c', true, true, true, true, '')", 'function_denied'],
    ["SELECT database_to_xml('queryguard', true, true, true, true, '')", 'function_denied'],
    ["SELECT schema_to_xml('public', true, true, true, true, '')", 'function_denied'],
    ["SELECT schema_to_xmlschema('public', true, true, true, true, '')", 'function_denied'],
  ];

  it.each(deniedFunctions)('denies %s', async (sql, rule) => {
    await deny(sql, rule);
  });

  it('allows aggregate and window functions outside the deny list', async () => {
    await allow('SELECT count(*), sum(total_cents), avg(total_cents) FROM orders');
    await allow('SELECT lag(total_cents) OVER (ORDER BY created_at) FROM orders');
  });
});

describe('LIMIT enforcement', () => {
  it('applies the default row limit when the query has no LIMIT', async () => {
    const verdict = await allow('SELECT id FROM users');
    expect(verdict.limit).toBe(policy.limits.default_row_limit);
  });

  it('respects an explicit LIMIT below the cap', async () => {
    const verdict = await allow('SELECT id FROM users LIMIT 100');
    expect(verdict.limit).toBe(100);
  });

  it('clamps LIMIT to the policy max', async () => {
    const verdict = await allow('SELECT id FROM users LIMIT 100000');
    expect(verdict.limit).toBe(policy.limits.max_row_limit);
  });

  it('treats a parameterized LIMIT as the hard cap', async () => {
    const verdict = await allow('SELECT id FROM users LIMIT $1');
    expect(verdict.limit).toBe(policy.limits.max_row_limit);
  });

  it('treats LIMIT ALL as the hard cap', async () => {
    const verdict = await allow('SELECT * FROM users LIMIT ALL');
    expect(verdict.limit).toBe(policy.limits.max_row_limit);
  });

  it('caps set operations at the default when the root has no LIMIT', async () => {
    const verdict = await allow('SELECT id FROM users UNION SELECT user_id FROM orders');
    expect(verdict.limit).toBe(policy.limits.default_row_limit);
  });

  it('extracts the limit from the inner SELECT of EXPLAIN', async () => {
    const verdict = await allow('EXPLAIN SELECT id FROM users LIMIT 42');
    expect(verdict.limit).toBe(42);
  });

  it('applies the default with OFFSET-only', async () => {
    const verdict = await allow('SELECT id FROM users OFFSET 10');
    expect(verdict.limit).toBe(policy.limits.default_row_limit);
  });

  it('denies a negative LIMIT', async () => {
    await deny('SELECT id FROM users LIMIT -1', 'invalid_limit');
  });
});

describe('concurrency', () => {
  it('validates concurrent queries independently', async () => {
    const sqls = [
      'SELECT 1',
      'INSERT INTO tenants (name) VALUES ($1)',
      'SELECT * FROM users',
      'DROP TABLE users',
    ];
    const verdicts = await Promise.all(sqls.map((sql) => validateQuery(sql, policy)));
    expect(verdicts.map((verdict) => verdict.verdict)).toEqual(['allow', 'deny', 'allow', 'deny']);
  });
});
