-- 005: the audit event of the Windows app's browser sign-in (POST /v1/auth/desktop/exchange, auth/src/desktopHandoff.ts).
-- Its one-time codes live in Better Auth's existing verification table (60 s): no new table. Idempotent; older releases
-- never write the new type (rollback-safe).

ALTER TABLE auth.auth_events DROP CONSTRAINT IF EXISTS auth_events_type_check;
ALTER TABLE auth.auth_events ADD CONSTRAINT auth_events_type_check CHECK (type IN ('sign_up', 'sign_in', 'sign_in_failed',
  'sign_in_throttled', 'sign_out', 'email_verified', 'password_changed', 'password_reset', 'sessions_revoked',
  'account_deleted', 'mfa_enabled', 'mfa_disabled', 'mfa_backup_codes_regenerated', 'mfa_challenge_passed',
  'mfa_challenge_failed', 'social_sign_in', 'social_linked', 'desktop_handoff'));

INSERT INTO gw.schema_migrations (version) VALUES (5) ON CONFLICT (version) DO NOTHING;
