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
  it('allows bare PII projections in both branches', () =>
    allow('SELECT email FROM users UNION SELECT full_name FROM users'));
});
