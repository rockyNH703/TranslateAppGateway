-- 002 (P2, accounts): the account service's schema `auth`, its least-privilege runtime role `auth_rw`, and the gateway's
-- revocation view `gw.active_sessions`. Applied by deploy.sh as the database owner, in one transaction, before the
-- services start (neither service runs DDL). Idempotent. Non-destructive. Rollback: an older release ignores `auth`.
-- The tables are exactly what Better Auth 1.7.30 generates for auth/src/auth.ts (getMigrations().compileMigrations(),
-- verified to leave no pending change); the auth service refuses to start if its schema ever drifts from its config.
-- Stored: account data only (name, email, password hash, sessions, verification tokens, signing keys). Never any
-- translation or speech content.

CREATE SCHEMA IF NOT EXISTS auth;

CREATE TABLE IF NOT EXISTS auth."user" (
  "id" text NOT NULL PRIMARY KEY,
  "name" text NOT NULL,
  "email" text NOT NULL UNIQUE,
  "emailVerified" boolean NOT NULL,
  "image" text,
  "createdAt" timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
  "updatedAt" timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS auth."session" (
  "id" text NOT NULL PRIMARY KEY,
  "expiresAt" timestamptz NOT NULL,
  "token" text NOT NULL UNIQUE,
  "createdAt" timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
  "updatedAt" timestamptz NOT NULL,
  "ipAddress" text,
  "userAgent" text,
  "userId" text NOT NULL REFERENCES auth."user" ("id") ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS auth."account" (
  "id" text NOT NULL PRIMARY KEY,
  "accountId" text NOT NULL,
  "providerId" text NOT NULL,
  "userId" text NOT NULL REFERENCES auth."user" ("id") ON DELETE CASCADE,
  "accessToken" text,
  "refreshToken" text,
  "idToken" text,
  "accessTokenExpiresAt" timestamptz,
  "refreshTokenExpiresAt" timestamptz,
  "scope" text,
  "password" text,
  "createdAt" timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
  "updatedAt" timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS auth."verification" (
  "id" text NOT NULL PRIMARY KEY,
  "identifier" text NOT NULL,
  "value" text NOT NULL,
  "expiresAt" timestamptz NOT NULL,
  "createdAt" timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
  "updatedAt" timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS auth."jwks" (
  "id" text NOT NULL PRIMARY KEY,
  "publicKey" text NOT NULL,
  "privateKey" text NOT NULL, -- encrypted with BETTER_AUTH_SECRET (AES-256-GCM) by Better Auth
  "createdAt" timestamptz NOT NULL,
  "expiresAt" timestamptz,
  "alg" text,
  "crv" text
);

CREATE INDEX IF NOT EXISTS "session_userId_idx" ON auth."session" ("userId");
CREATE INDEX IF NOT EXISTS "account_userId_idx" ON auth."account" ("userId");
CREATE INDEX IF NOT EXISTS "verification_identifier_idx" ON auth."verification" ("identifier");

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'auth_rw') THEN
    CREATE ROLE auth_rw NOLOGIN;
  END IF;
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO auth_rw', current_database());
END $$;

-- Runtime role of the account service: data in schema auth only. No DDL, no other schema, no escalation. LOGIN and the
-- password are set by deploy.sh from /etc/<project>/secrets/auth_db_password (never stored in this file).
ALTER ROLE auth_rw NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;
ALTER ROLE auth_rw SET search_path = auth;
REVOKE ALL ON SCHEMA auth FROM PUBLIC;
GRANT USAGE ON SCHEMA auth TO auth_rw;
REVOKE CREATE ON SCHEMA auth FROM auth_rw;
GRANT SELECT, INSERT, UPDATE, DELETE ON auth."user", auth."session", auth."account", auth."verification", auth."jwks" TO auth_rw;
REVOKE ALL ON ALL TABLES IN SCHEMA gw FROM auth_rw;

-- The gateway's view of live login sessions (logout, deletion and expiry revoke its tokens). Owned by the migration
-- runner, so gw_rw reads these three columns without any right on schema auth (no tokens, IPs or user data).
CREATE OR REPLACE VIEW gw.active_sessions AS
  SELECT "id" AS id, "userId" AS user_id, "expiresAt" AS expires_at FROM auth."session";
REVOKE ALL ON gw.active_sessions FROM PUBLIC;
GRANT SELECT ON gw.active_sessions TO gw_rw;

INSERT INTO gw.schema_migrations (version) VALUES (2) ON CONFLICT (version) DO NOTHING;
