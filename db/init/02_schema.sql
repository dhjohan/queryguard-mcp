-- Synthetic schema spanning the three sensitivity tiers (ARCHITECTURE.md §6).
-- Hard-secret columns are revoked from queryguard_ro at the role level.

CREATE TABLE tenants (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL REFERENCES tenants (id),
  email text NOT NULL,             -- masked PII
  phone text,                      -- masked PII
  full_name text NOT NULL,         -- masked PII
  password_hash text NOT NULL,     -- hard secret, revoked
  ssn_encrypted text,              -- hard secret, revoked
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_key ON users (email);
CREATE INDEX users_tenant_id_idx ON users (tenant_id);

CREATE TABLE orders (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL REFERENCES tenants (id),
  user_id bigint NOT NULL REFERENCES users (id),
  status text NOT NULL CHECK (status IN ('pending', 'paid', 'shipped', 'refunded')),
  total_cents integer NOT NULL CHECK (total_cents >= 0),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX orders_user_id_idx ON orders (user_id);
CREATE INDEX orders_tenant_id_idx ON orders (tenant_id);

CREATE TABLE order_items (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  order_id bigint NOT NULL REFERENCES orders (id),
  product_name text NOT NULL,
  quantity integer NOT NULL CHECK (quantity > 0),
  unit_price_cents integer NOT NULL CHECK (unit_price_cents >= 0)
);
CREATE INDEX order_items_order_id_idx ON order_items (order_id);

CREATE TABLE payments (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  order_id bigint NOT NULL REFERENCES orders (id),
  provider text NOT NULL,
  card_last4 text,
  amount_cents integer NOT NULL CHECK (amount_cents >= 0),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX payments_order_id_idx ON payments (order_id);

CREATE TABLE audit_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL REFERENCES tenants (id),
  actor text NOT NULL,
  event_type text NOT NULL,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
-- Deliberately no index on audit_events(event_type): EXPLAIN must show a real
-- Seq Scan for cost-budget tests in Phase 3.

CREATE TABLE api_keys (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL REFERENCES tenants (id),
  label text NOT NULL,
  secret_hash text NOT NULL,       -- hard secret, revoked
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX api_keys_tenant_id_idx ON api_keys (tenant_id);

-- A table-level SELECT would make column REVOKEs ineffective, so the two
-- tables with hard secrets grant SELECT on an explicit column list instead.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM queryguard_ro;
GRANT USAGE ON SCHEMA public TO queryguard_ro;
GRANT SELECT ON tenants, orders, order_items, payments, audit_events TO queryguard_ro;
GRANT SELECT (id, tenant_id, email, phone, full_name, status, created_at)
  ON users TO queryguard_ro;
GRANT SELECT (id, tenant_id, label, created_at)
  ON api_keys TO queryguard_ro;
