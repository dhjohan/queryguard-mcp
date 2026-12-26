-- Local development sandbox role. The password is a placeholder and matches
-- .env.example; it is not a secret and must never be reused outside local dev.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'queryguard_ro') THEN
    CREATE ROLE queryguard_ro LOGIN PASSWORD 'change_me_local_only';
  END IF;
END
$$;

-- Security floor (ARCHITECTURE.md §3): never relax these for convenience.
ALTER ROLE queryguard_ro SET default_transaction_read_only = on;
ALTER ROLE queryguard_ro SET statement_timeout = '3000ms';
ALTER ROLE queryguard_ro SET lock_timeout = '500ms';
ALTER ROLE queryguard_ro SET idle_in_transaction_session_timeout = '5000ms';
ALTER ROLE queryguard_ro SET search_path = public;

DO $$
BEGIN
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO queryguard_ro', current_database());
END
$$;
