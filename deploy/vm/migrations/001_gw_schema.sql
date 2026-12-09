-- 001 (audit 2026-12-09): the gateway's own schema `gw` and its least-privilege runtime role `gw_rw`.
-- Applied by deploy.sh as the database owner, inside the postgres container, in one transaction, before the gateway
-- starts (the gateway itself never runs DDL). Idempotent: safe to apply again. Non-destructive: existing tables move
-- from `public` into `gw` with their rows. Rollback: an older release recreates empty tables in `public` on its own
-- (budgets restart from zero; nothing else is stored), or `ALTER TABLE gw.<t> SET SCHEMA public` brings the rows back.

CREATE SCHEMA IF NOT EXISTS gw;

CREATE TABLE IF NOT EXISTS gw.schema_migrations (
  version integer PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
  IF to_regclass('public.budget_windows') IS NOT NULL AND to_regclass('gw.budget_windows') IS NULL THEN
    ALTER TABLE public.budget_windows SET SCHEMA gw;
  END IF;
  IF to_regclass('public.security_events') IS NOT NULL AND to_regclass('gw.security_events') IS NULL THEN
    ALTER TABLE public.security_events SET SCHEMA gw;
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS gw.budget_windows (
  name text NOT NULL,
  key text NOT NULL,
  window_start timestamptz NOT NULL,
  used bigint NOT NULL CHECK (used >= 0),
  PRIMARY KEY (name, key)
);

CREATE TABLE IF NOT EXISTS gw.security_events (
  hour timestamptz NOT NULL,
  kind text NOT NULL,
  ip_fp text NOT NULL,
  count integer NOT NULL CHECK (count > 0),
  PRIMARY KEY (hour, kind, ip_fp)
);

-- Budget windows are aligned to the clock hour from now on (instances add their spend to the same window).
UPDATE gw.budget_windows SET window_start = date_trunc('hour', window_start)
WHERE window_start <> date_trunc('hour', window_start);

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gw_rw') THEN
    CREATE ROLE gw_rw NOLOGIN;
  END IF;
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO gw_rw', current_database());
  -- No temporary tables either (only the owner and gw_rw connect; the owner is superuser and unaffected).
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $$;

-- Runtime role: data only. No DDL, no ownership, no other schema, no privilege escalation. LOGIN and the password are
-- set by deploy.sh from /etc/<project>/secrets/gw_db_password (never stored in this file).
ALTER ROLE gw_rw NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 10;
ALTER ROLE gw_rw SET search_path = gw;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM gw_rw;
GRANT USAGE ON SCHEMA gw TO gw_rw;
REVOKE CREATE ON SCHEMA gw FROM gw_rw;
GRANT SELECT, INSERT, UPDATE, DELETE ON gw.budget_windows, gw.security_events TO gw_rw;
GRANT SELECT ON gw.schema_migrations TO gw_rw;

INSERT INTO gw.schema_migrations (version) VALUES (1) ON CONFLICT (version) DO NOTHING;
