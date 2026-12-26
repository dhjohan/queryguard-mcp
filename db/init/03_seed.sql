-- Deterministic synthetic data. Volumes are large enough that EXPLAIN produces
-- meaningful row estimates and seq scans.

INSERT INTO tenants (name)
SELECT 'tenant-' || g
FROM generate_series(1, 25) AS g;

INSERT INTO users (tenant_id, email, phone, full_name, password_hash, ssn_encrypted, status)
SELECT
  1 + (g % 25),
  'user' || g || '@example.com',
  '+1555' || lpad((g % 10000)::text, 4, '0'),
  'User ' || g,
  'argon2id$placeholder$' || md5(g::text),
  'enc:' || md5('ssn' || g::text),
  CASE WHEN g % 20 = 0 THEN 'disabled' ELSE 'active' END
FROM generate_series(1, 10000) AS g;

INSERT INTO orders (tenant_id, user_id, status, total_cents, created_at)
SELECT
  1 + (g % 25),
  1 + (g % 10000),
  (ARRAY['pending', 'paid', 'shipped', 'refunded'])[1 + (g % 4)],
  100 + (g % 50000),
  now() - (g % 365) * interval '1 day'
FROM generate_series(1, 250000) AS g;

INSERT INTO order_items (order_id, product_name, quantity, unit_price_cents)
SELECT
  o.id,
  'Product ' || (o.id % 50),
  1 + (o.id % 5),
  100 + (o.id % 10000)
FROM orders AS o
WHERE o.id % 2 = 0;

INSERT INTO payments (order_id, provider, card_last4, amount_cents, created_at)
SELECT
  o.id,
  'stripe',
  '4242',
  o.total_cents,
  o.created_at + interval '1 hour'
FROM orders AS o
WHERE o.status IN ('paid', 'shipped');

INSERT INTO audit_events (tenant_id, actor, event_type, payload, created_at)
SELECT
  1 + (g % 25),
  'user' || (1 + (g % 10000)),
  (ARRAY['login', 'logout', 'order.created', 'order.refunded', 'key.rotated'])[1 + (g % 5)],
  jsonb_build_object('seq', g, 'tenant_id', 1 + (g % 25)),
  now() - (g % 180) * interval '1 hour'
FROM generate_series(1, 50000) AS g;

INSERT INTO api_keys (tenant_id, label, secret_hash)
SELECT
  1 + (g % 25),
  'key-' || g,
  'sha256$placeholder$' || md5('key' || g::text)
FROM generate_series(1, 500) AS g;

ANALYZE;
