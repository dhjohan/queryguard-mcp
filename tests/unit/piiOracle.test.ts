import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { type FirewallRule, validateQuery } from '../../src/policy/astFirewall.js';
import { loadPolicy } from '../../src/policy/schema.js';

const policyPath = fileURLToPath(new URL('../../db/policy.yaml', import.meta.url));
const policy = loadPolicy(policyPath);

async function allow(sql: string): Promise<void> {
  const verdict = await validateQuery(sql, policy);
  const detail = verdict.rule === undefined ? '' : ` (${verdict.rule}: ${verdict.reason})`;
  expect(verdict.verdict, `expected allow for ${JSON.stringify(sql)}${detail}`).toBe('allow');
}

async function deny(sql: string, rule?: FirewallRule): Promise<void> {
  const verdict = await validateQuery(sql, policy);
  expect(verdict.verdict, `expected deny for ${JSON.stringify(sql)}`).toBe('deny');
  if (rule !== undefined) {
    expect(verdict.rule).toBe(rule);
  }
  expect(verdict.reason).toBeTruthy();
}

describe('bare PII projections (maskable by OID — allowed)', () => {
  const cases = [
    'SELECT email FROM users',
    'SELECT id, email, phone, full_name FROM users',
    'SELECT u.email FROM users u',
    'SELECT email AS contact FROM users',
    'SELECT users.email FROM users',
    'SELECT public.users.email FROM public.users',
    'WITH t AS (SELECT email FROM users) SELECT email FROM t',
    'WITH t AS (SELECT id, email FROM users) SELECT t.email FROM t',
    'SELECT email FROM (SELECT email FROM users) sub',
    'SELECT email FROM users WHERE id = 42',
    'SELECT * FROM users',
  ];
  it.each(cases)('allows %s', allow);
});

describe('predicate oracles (denied)', () => {
  const cases: Array<[string, FirewallRule]> = [
    ["SELECT * FROM users WHERE email LIKE 'a%'", 'pii_predicate_oracle'],
    ["SELECT * FROM users WHERE email = 'x@example.com'", 'pii_predicate_oracle'],
    ['SELECT * FROM users WHERE phone IS NOT NULL', 'pii_predicate_oracle'],
    ['SELECT * FROM users ORDER BY phone', 'pii_predicate_oracle'],
    ['SELECT * FROM users ORDER BY full_name', 'pii_predicate_oracle'],
    ['SELECT * FROM users GROUP BY email', 'pii_predicate_oracle'],
    ['SELECT count(*) FROM users GROUP BY full_name', 'pii_predicate_oracle'],
    [
      'SELECT tenant_id FROM users GROUP BY tenant_id HAVING max(email) > $1',
      'pii_predicate_oracle',
    ],
    ['SELECT * FROM users u JOIN orders o ON u.email = o.user_id', 'pii_predicate_oracle'],
    ['SELECT * FROM users u1 JOIN users u2 USING (email)', 'pii_predicate_oracle'],
    [
      'SELECT * FROM orders WHERE user_id IN (SELECT id FROM users WHERE email IS NOT NULL)',
      'pii_predicate_oracle',
    ],
    // Whole secrets are PII too: filtering on them is an oracle even though
    // the DB also revokes the column.
    ["SELECT * FROM users WHERE password_hash = 'x'", 'pii_predicate_oracle'],
    ["SELECT * FROM api_keys WHERE secret_hash LIKE 'a%'", 'pii_predicate_oracle'],
  ];
  it.each(cases)('denies %s', async (sql, rule) => deny(sql, rule));
});

describe('projection expressions over PII (tableID=0 — denied)', () => {
  const cases: Array<[string, FirewallRule]> = [
    ['SELECT left(email, 3) FROM users', 'pii_projection_expression'],
    ['SELECT upper(email) FROM users', 'pii_projection_expression'],
    ["SELECT email || '@x.com' FROM users", 'pii_projection_expression'],
    ["SELECT encode(email::bytea, 'hex') FROM users", 'pii_projection_expression'],
    ['SELECT count(email) FROM users', 'pii_projection_expression'],
    ['SELECT coalesce(email, $1) FROM users', 'pii_projection_expression'],
    ['SELECT substring(full_name from 1 for 2) FROM users', 'pii_projection_expression'],
    ['SELECT row_number() OVER (ORDER BY email) FROM users', 'pii_projection_expression'],
    ['SELECT (email)->>$1 FROM users', 'pii_projection_expression'],
  ];
  it.each(cases)('denies %s', async (sql, rule) => deny(sql, rule));
});

describe('whole-row references (composite, unmaskable — denied)', () => {
  it('denies to_jsonb(u) over a PII-bearing relation', () =>
    deny('SELECT to_jsonb(u) FROM users u', 'pii_projection_expression'));
  it('denies a bare whole-row projection', () =>
    deny('SELECT u FROM users u', 'pii_projection_expression'));
  it('allows to_jsonb(o) over a relation without PII', () =>
    allow('SELECT to_jsonb(o) FROM orders o'));
});

describe('subquery / sublink PII (denied)', () => {
  it('denies a scalar sublink returning PII in a projection', () =>
    deny('SELECT (SELECT email FROM users) AS leaked FROM orders', 'pii_projection_expression'));
  it('denies a sublink returning PII inside a predicate', () =>
    deny(
      'SELECT * FROM orders WHERE user_id IN (SELECT email FROM users)',
      'pii_predicate_oracle',
    ));
  it('allows a correlated sublink over non-PII columns', () =>
    allow('SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)'));
  it('denies a correlated sublink referencing an outer PII column', () =>
    deny(
      'SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.email)',
      'pii_predicate_oracle',
    ));
});

describe('CTE column lineage (denied when filtered or expressed over)', () => {
  const cases: Array<[string, FirewallRule]> = [
    [
      "WITH t AS (SELECT email FROM users) SELECT * FROM t WHERE email LIKE 'a%'",
      'pii_predicate_oracle',
    ],
    ['WITH t AS (SELECT email FROM users) SELECT * FROM t ORDER BY email', 'pii_predicate_oracle'],
    [
      'WITH t AS (SELECT email FROM users) SELECT upper(t.email) FROM t',
      'pii_projection_expression',
    ],
    [
      'WITH t AS (SELECT id, email FROM users) SELECT t.id FROM t WHERE t.email IS NOT NULL',
      'pii_predicate_oracle',
    ],
    // Star over a PII table inherits the PII column names.
    [
      "WITH t AS (SELECT * FROM users) SELECT * FROM t WHERE email LIKE 'a%'",
      'pii_predicate_oracle',
    ],
    // Lineage chains through nested CTEs.
    [
      "WITH a AS (SELECT email FROM users), b AS (SELECT email FROM a) SELECT * FROM b WHERE email LIKE 'a%'",
      'pii_predicate_oracle',
    ],
  ];
  it.each(cases)('denies %s', async (sql, rule) => deny(sql, rule));

  it('allows a CTE that projects no PII column', () =>
    allow('WITH t AS (SELECT id, status FROM users) SELECT * FROM t WHERE status = $1'));
});

describe('subquery-in-FROM lineage (denied when filtered or expressed over)', () => {
  it('denies filtering on a wrapped PII column', () =>
    deny(
      "SELECT * FROM (SELECT email FROM users) sub WHERE sub.email = 'x'",
      'pii_predicate_oracle',
    ));
  it('denies an expression over a wrapped PII column', () =>
    deny(
      'SELECT left(sub.email, 2) FROM (SELECT email FROM users) sub',
      'pii_projection_expression',
    ));
  it('allows a bare projection through the subquery', () =>
    allow('SELECT email FROM (SELECT email FROM users) sub'));
});

describe('legitimate analytics (allowed)', () => {
  const cases = [
    'SELECT id, status, created_at FROM users WHERE status = $1 ORDER BY created_at',
    'SELECT count(*) FROM users',
    'SELECT status, count(*) FROM users GROUP BY status',
    'SELECT u.tenant_id, count(o.id) AS orders, sum(o.total_cents) AS revenue FROM users u JOIN orders o ON o.user_id = u.id GROUP BY u.tenant_id HAVING count(o.id) > 5 ORDER BY revenue DESC LIMIT 100',
    'SELECT o.product_name, sum(oi.quantity) FROM order_items oi JOIN orders o ON o.id = oi.order_id GROUP BY o.product_name',
    'WITH monthly AS (SELECT date_trunc($1, created_at) AS month, sum(total_cents) AS total FROM orders GROUP BY 1) SELECT * FROM monthly',
    'SELECT email FROM users LIMIT 10',
  ];
  it.each(cases)('allows %s', allow);
});

describe('EXPLAIN unwrapping', () => {
  it('allows EXPLAIN of a bare PII projection', () => allow('EXPLAIN SELECT email FROM users'));
  it('denies a PII oracle inside the EXPLAINed SELECT', () =>
    deny("EXPLAIN SELECT * FROM users WHERE email LIKE 'a%'", 'pii_predicate_oracle'));
  it('denies a PII expression inside the EXPLAINed SELECT', () =>
    deny('EXPLAIN SELECT left(email, 3) FROM users', 'pii_projection_expression'));
});

describe('set operations', () => {
  it('allows a union over non-PII columns', () =>
    allow('SELECT id FROM users UNION SELECT user_id FROM orders'));
  it('denies a union whose branches carry PII (result not reliably maskable)', () =>
    deny('SELECT email FROM users UNION SELECT full_name FROM users', 'pii_projection_expression'));
  it('denies a union where only one branch carries PII', () =>
    deny('SELECT email FROM users UNION SELECT id FROM orders', 'pii_projection_expression'));
});

describe('IN / ANY sublink left-hand side (testexpr)', () => {
  const cases: Array<[string, FirewallRule]> = [
    ['SELECT * FROM users WHERE email IN (SELECT user_id FROM orders)', 'pii_predicate_oracle'],
    ['SELECT * FROM users WHERE email = ANY (SELECT user_id FROM orders)', 'pii_predicate_oracle'],
    ['SELECT * FROM users WHERE phone IN (SELECT user_id FROM orders)', 'pii_predicate_oracle'],
  ];
  it.each(cases)('denies %s', async (sql, rule) => deny(sql, rule));
  it('allows a non-PII testexpr', () =>
    allow('SELECT * FROM orders WHERE user_id IN (SELECT id FROM users)'));
});

describe('JSON_TABLE / XMLTABLE / LATERAL function inputs', () => {
  const cases: Array<[string, FirewallRule]> = [
    [
      "SELECT jt.x FROM users u, LATERAL JSON_TABLE(to_jsonb(u.email), '$' COLUMNS (x text PATH '$')) AS jt",
      'pii_projection_expression',
    ],
    [
      "SELECT * FROM users u, LATERAL XMLTABLE('/x' PASSING u.email COLUMNS x text PATH '.') AS t",
      'pii_projection_expression',
    ],
    ['SELECT * FROM users u, LATERAL unnest(ARRAY[u.email]) AS t(x)', 'pii_projection_expression'],
  ];
  it.each(cases)('denies %s', async (sql, rule) => deny(sql, rule));
  it('allows JSON_TABLE over a non-PII relation', () =>
    allow(
      "SELECT jt.x FROM orders o, LATERAL JSON_TABLE(to_jsonb(o), '$' COLUMNS (x text PATH '$')) AS jt",
    ));
  it('allows LATERAL over a non-PII column', () =>
    allow('SELECT * FROM orders o, LATERAL unnest(ARRAY[o.status]) AS t(x)'));
});

describe('LIMIT / OFFSET subquery oracles', () => {
  const cases: Array<[string, FirewallRule]> = [
    [
      "SELECT id FROM users LIMIT CASE WHEN (SELECT count(*) FROM users WHERE email LIKE 'a%') > 0 THEN 1 ELSE 0 END",
      'pii_predicate_oracle',
    ],
    [
      "SELECT id FROM users OFFSET (SELECT count(*) FROM users WHERE email LIKE 'a%')",
      'pii_predicate_oracle',
    ],
  ];
  it.each(cases)('denies %s', async (sql, rule) => deny(sql, rule));
  it('allows a constant LIMIT/OFFSET', () => allow('SELECT id FROM users LIMIT 10 OFFSET 5'));
});

describe('NATURAL JOIN oracle', () => {
  const cases: Array<[string, FirewallRule]> = [
    [
      'WITH a AS (SELECT email FROM users), b AS (SELECT email FROM users) SELECT * FROM a NATURAL JOIN b',
      'pii_predicate_oracle',
    ],
    [
      'WITH c AS (SELECT email FROM users) SELECT * FROM c NATURAL JOIN c c2',
      'pii_predicate_oracle',
    ],
    ['SELECT * FROM users NATURAL JOIN users u2', 'pii_predicate_oracle'],
  ];
  it.each(cases)('denies %s', async (sql, rule) => deny(sql, rule));
  it('allows a NATURAL JOIN over non-PII relations', () =>
    allow('SELECT * FROM orders NATURAL JOIN order_items'));
});

describe('CTE / subquery-alias resolution (base tables are not shadowed)', () => {
  it('denies an inner base-table reference shadowed by an outer subquery alias', () =>
    deny(
      "SELECT * FROM (SELECT 1 AS x) users WHERE EXISTS (SELECT 1 FROM users WHERE email LIKE 'a%')",
      'pii_predicate_oracle',
    ));
  it('resolves a schema-qualified name to the base table even when a CTE shares the name', () =>
    deny(
      "WITH users AS (SELECT 1 AS id) SELECT * FROM public.users u WHERE u.email LIKE 'a%'",
      'pii_predicate_oracle',
    ));
});

describe('ORDER BY / GROUP BY ordinal and alias resolution', () => {
  const cases: Array<[string, FirewallRule]> = [
    ['SELECT id, email FROM users ORDER BY 2', 'pii_predicate_oracle'],
    ['SELECT email AS e FROM users ORDER BY e', 'pii_predicate_oracle'],
    ['SELECT id, email FROM users GROUP BY 2', 'pii_predicate_oracle'],
    ['SELECT * FROM users ORDER BY 3', 'pii_predicate_oracle'],
    ['SELECT * FROM users GROUP BY GROUPING SETS ((2))', 'pii_predicate_oracle'],
  ];
  it.each(cases)('denies %s', async (sql, rule) => deny(sql, rule));
  it('allows an ordinal over a non-PII explicit projection', () =>
    allow('SELECT id, status FROM users ORDER BY 1'));
  it('allows an out-of-range ordinal (names no column)', () =>
    allow('SELECT id FROM users ORDER BY 2'));
  it('allows ORDER BY a non-PII output alias', () =>
    allow('SELECT status AS s FROM users ORDER BY s'));
});

describe('CTE / subquery column aliases (aliascolnames lineage)', () => {
  it('denies filtering on a CTE column renamed over a PII position', () =>
    deny(
      "WITH t(x) AS (SELECT email FROM users) SELECT * FROM t WHERE x LIKE 'a%'",
      'pii_predicate_oracle',
    ));
  it('allows a bare projection through a renamed CTE column', () =>
    allow('WITH t(x) AS (SELECT email FROM users) SELECT x FROM t'));
  it('denies an expression over a renamed subquery PII column', () =>
    deny(
      'SELECT left(sub.x, 2) FROM (SELECT email AS x FROM users) sub',
      'pii_projection_expression',
    ));
});

describe('VALUES rows and star-in-expression', () => {
  it('denies a sublink returning PII inside VALUES', () =>
    deny(
      'SELECT * FROM (VALUES ((SELECT email FROM users LIMIT 1))) AS v(x)',
      'pii_projection_expression',
    ));
  it('denies a whole-row/star reference inside an expression', () =>
    deny('SELECT count(u.*) FROM users u', 'pii_projection_expression'));
  it('allows count(*) (aggregate star, not a column star)', () =>
    allow('SELECT count(*) FROM users'));
});
