-- 003: account-security state of the auth service (auth/src/security.ts). Idempotent; applied as the owner by deploy.sh.
-- Older releases ignore these tables (rollback-safe).

-- Per-address sign-in throttle: the key is a SHA-256 of the normalised email (never the email itself).
CREATE TABLE IF NOT EXISTS auth.login_throttle (
  key text PRIMARY KEY,
  window_start timestamptz NOT NULL,
  failures integer NOT NULL CHECK (failures >= 0)
);

-- Security audit trail: no emails, passwords, tokens or content; the address truncated to /24 or /48; 90-day retention
-- (the auth service purges it hourly); a deleted account's rows are removed with it.
CREATE TABLE IF NOT EXISTS auth.auth_events (
  id bigserial PRIMARY KEY,
  user_id text,
  type text NOT NULL CHECK (type IN ('sign_up', 'sign_in', 'sign_in_failed', 'sign_in_throttled', 'sign_out', 'email_verified',
    'password_changed', 'password_reset', 'sessions_revoked', 'account_deleted')),
  at timestamptz NOT NULL DEFAULT now(),
  ip_prefix text,
  user_agent text CHECK (user_agent IS NULL OR length(user_agent) <= 200)
);
CREATE INDEX IF NOT EXISTS auth_events_user_at_idx ON auth.auth_events (user_id, at);
CREATE INDEX IF NOT EXISTS auth_events_at_idx ON auth.auth_events (at);

GRANT SELECT, INSERT, UPDATE, DELETE ON auth.login_throttle, auth.auth_events TO auth_rw;
GRANT USAGE, SELECT ON SEQUENCE auth.auth_events_id_seq TO auth_rw;

INSERT INTO gw.schema_migrations (version) VALUES (3) ON CONFLICT (version) DO NOTHING;
