# Verba central identity: one account service for web, Windows, macOS, Android and iOS

One account service (`auth/`, Better Auth 1.7.30, Postgres schema `auth`, role `auth_rw`) is the only place accounts,
passwords and sessions live. Every client signs in against it; the translation gateway trusts only its 5-minute EdDSA
tokens (JWKS at `/v1/auth/jwks`, `iss` = the public origin, `aud` = `verba-gateway`) and re-checks the login session on
every request (`gw.active_sessions`, ≤ 30 s), so sign-out, revocation, password change and deletion reach every
platform. No client keeps its own user store.

## 1. How each platform holds its session

| Platform | Session credential | Where it is kept | Gateway token |
|---|---|---|---|
| Web | `__Secure-better-auth.session_token` cookie (HttpOnly, Secure, SameSite=Lax, 7 days sliding) | browser cookie jar, never readable by page script; `get-session` answers without the token; the bearer copy is stripped for browsers | `GET /v1/auth/token` (same origin, cookie) → kept in memory only |
| Windows / macOS (Tauri) | bearer session token (`token.signature`), from the `set-auth-token` response header of sign-in | OS credential store (Windows Credential Manager / macOS Keychain); never in files or logs | `GET /v1/auth/token` with `Authorization: Bearer <session token>`; origin `tauri://localhost` or `http://tauri.localhost` (CORS allowed, no credentials mode) |
| Android / iOS | bearer session token, as above (the app sends no Origin and no `Sec-Fetch-*`) | Android Keystore-backed storage / iOS Keychain (expo-secure-store) | same as desktop |

Rules for every client:
- Ask for a new gateway token when the current one is within 30 s of `exp` or after a gateway `401 token_expired`;
  never store gateway tokens on disk.
- A `401` from `/v1/auth/token` (or `close 4401` on the speech socket) means the login session is over (signed out,
  revoked, password changed elsewhere, deleted): clear all content and show Sign in.
- Bearer tokens are signed (`requireSignature`); an unsigned or altered token is refused.

## 2. Endpoints (all under `/v1/auth`, JSON)

| Purpose | Endpoint | Notes |
|---|---|---|
| Sign up | `POST /sign-up/email {name,email,password,callbackURL}` | Same 200 for new and existing addresses (no enumeration); verification email sent |
| Verify email | `GET /verify-email?token=…` (the emailed link, opened in a browser) | Signs that browser in; native apps then sign in with the password |
| Resend verification | `POST /send-verification-email {email,callbackURL}` | 3 per 10 min per client address |
| Sign in | `POST /sign-in/email {email,password}` | `403 EMAIL_NOT_VERIFIED`; `401` wrong credentials; `429 TOO_MANY_ATTEMPTS` + `Retry-After` after 5 attempts for that email from one network (/24 or /48) or 30 from all networks in 15 min, counted atomically before the password check; the same for addresses with no account; a success clears it |
| Session | `GET /get-session` | `{user, session}` without the session token or IP |
| Gateway token | `GET /token` | `{token}`: EdDSA JWT, 5 min, claims `sub sid iss aud iat exp` only |
| Sign out | `POST /sign-out` | |
| Forgot / reset password | `POST /request-password-reset {email,redirectTo}` → emailed link → `POST /reset-password {newPassword,token}` | Same answer for unknown addresses; link valid 1 h, once; all sessions end; notice email |
| Change password | `POST /change-password {currentPassword,newPassword}` | Every other device is always signed out; notice email; 5 password re-checks per account per 15 min (also for delete-user) |
| Devices | `GET /devices` → `{devices:[{id,current,createdAt,lastActiveAt,expiresAt,userAgent}]}` | No tokens in the answer |
| Sign out one device | `POST /devices/revoke {id}` | Own devices only (`404 DEVICE_NOT_FOUND` otherwise) |
| Sign out other devices / everywhere | `POST /revoke-other-sessions`, `POST /revoke-sessions` | |
| Delete account | `POST /delete-user {password}` | Password re-check; sessions, credentials and audit rows go with it |

Password policy (sign-up, reset, change): 10–128 characters (`PASSWORD_TOO_SHORT` / `_TOO_LONG`), not on the
common-password list (`PASSWORD_TOO_COMMON`), not containing the email's name part or the account name
(`PASSWORD_CONTAINS_EMAIL`). Disabled (token-revealing): `/list-sessions`, `/revoke-session`.

## 3. Abuse controls, retention, audit

- Per client address (auth service): sign-up 5 / 10 min, sign-in 10 / min, resend and reset requests 3 / 10 min,
  reset 10 / 10 min, delete 5 / 10 min, change-password 10 / 10 min, token 60 / min; edge 60 / min (burst 30) on all of
  `/v1/auth/`. Per email: 5 sign-in attempts per network and 30 over all networks / 15 min (one network cannot lock the owner out; a distributed attack on one account pauses its sign-in, an accepted trade-off without a captcha). Per account: 5 password re-checks / 15 min. Email links may only lead to Verba's web origin or a relative path. Global: 200 account emails / hour. No captcha (owner decision).
- Audit trail `auth.auth_events`: sign-up, sign-in, failed and throttled sign-in, sign-out, email verified, password
  changed / reset, sessions revoked, account deleted; address as /24 or /48, user agent ≤ 200 characters; 90 days;
  removed with the account.
- Failure and throttle events are written at most 30 per minute (a flood shows in the edge log instead); every auth
  database statement times out after 5 s.
- Known limits: a browser without Fetch Metadata (e.g. Safari < 16.4) sends neither Origin nor `Sec-Fetch-*` on a
  same-origin GET, so it could receive the signed bearer copy; the purge measures 24 h from sign-up, not from the last
  verification email.
- Hourly purge: unverified accounts after 24 h, expired sessions and verification rows, old events and throttle rows.

## 4. Comparison with OllaSuper's auth (its audit of 9 Dec 2026, commit 2163cae) and what was decided

| Area | OllaSuper | Verba before | Verba now (decision) |
|---|---|---|---|
| Framework / token | Convex Auth; RS256 60-min JWT also in `localStorage`; rotating refresh token | Better Auth; EdDSA 5-min JWT in memory; HttpOnly session cookie | **kept Verba's**: shorter token, nothing readable by page script; CSP `script-src 'self'` (OllaSuper F-03 does not apply) |
| Revocation | session row checked on every call | gateway checks the session view (≤ 30 s); speech sockets closed 4401 | **kept** |
| Enumeration | uniform answers | Better Auth uniform sign-up and reset answers | **kept**; the new per-email throttle answers the same for unknown addresses |
| Brute force | 5 failures / h per account | per client address only | **added** atomic per-email throttle (5 per network, 30 overall / 15 min) and per-account re-check limit |
| Password policy | 8–128, composition rules, 113-word list, no email/name | 10–128 | **added** common-password list and email/name check (length stays the main rule, per NIST 800-63B; no composition rules) |
| Edge / global limits | missing (its F-02) | edge + per-route limits, global email cap | **kept** |
| Captcha | none | removed by the owner | none (owner decision) |
| Devices UI, sign out everywhere | missing (its F-05) | missing | **added** `/devices`, revoke one, others or all |
| Session list exposing tokens | n/a | Better Auth `/list-sessions` returned every session token; `get-session` echoed the token | **fixed**: routes disabled, token removed from `get-session` |
| Password change | with revocation | missing | **added** (other devices always signed out) + notice email |
| Audit trail | 19 event types, /24 or /48, 90 days | none | **added** (10 types, same truncation and retention) |
| Unverified accounts | purged after 24 h | kept forever | **added** 24 h purge |
| Native clients | none built (system-browser OAuth planned) | web only | **added** the bearer contract + CORS for the desktop origins; the clients themselves wait for the owner's go-ahead |
| Email proof | 8-digit codes | links (1 h) | **kept links**: a code adds typing on every platform without a security gain here; a link verifies in a browser on any device |
| Google / Apple / MFA | Google; no MFA (its F-04) | email + password (owner decision D1) | **not added**: needs the owner's decision (Apple Sign-In becomes mandatory on iOS once Google is offered). MFA (TOTP via Better Auth's `twoFactor`) is the recommended next step |
| Session cap | 2 per account | none | **not added**: 5 platforms need more; the device list covers the risk |

## 5. Two-step verification (TOTP)

Authenticator-app codes (RFC 6238, 6 digits, 30 s, issuer `Verba`) plus 10 single-use backup codes, stored encrypted
(Better Auth `twoFactor`, table `auth."twoFactor"`, migration 004). Off until the first code is verified.

| Step | Request | Notes |
|---|---|---|
| Turn on | `POST /two-factor/enable {password}` → `{totpURI, backupCodes[10]}` | Show the QR of `totpURI` and the codes once; password omitted for Google/Apple-only accounts |
| Confirm | `POST /two-factor/verify-totp {code}` (signed in) | Turns it on; notice email |
| Sign in | `POST /sign-in/email` (or Google/Apple) → `200 {twoFactorRedirect:true, twoFactorMethods:["totp"]}`, no session; a 10-minute pending state | Web: signed `two_factor` cookie. Native: `set-two-factor-token` header, sent back as `X-Two-Factor-Token` |
| Second step | `POST /two-factor/verify-totp {code, trustDevice?}` or `POST /two-factor/verify-backup-code {code, trustDevice?}` | Session (web cookie / native `set-auth-token`); `trustDevice` skips the code on that device for 30 days (native: `set-trust-device-token` / `X-Trust-Device-Token`) |
| New backup codes | `POST /two-factor/generate-backup-codes {password}` | Old codes stop working; notice email |
| Turn off | `POST /two-factor/disable {password}` | Notice email |

Limits: 10 code attempts per minute per address, Better Auth's per-pending-sign-in attempt counter and account lock,
the per-account password re-check limit. Errors: `INVALID_CODE`, `INVALID_BACKUP_CODE`, `INVALID_TWO_FACTOR_COOKIE`
(pending step expired: sign in again), `TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE`, `ACCOUNT_TEMPORARILY_LOCKED`.
Google and Apple sign-ins are challenged too (Better Auth alone challenges password sign-ins only).

## 6. Google and Sign in with Apple

Off until the owner's console credentials are installed (`GET /providers` → `{google, apple}`).
- Web: `POST /sign-in/social {provider, callbackURL, errorCallbackURL, newUserCallbackURL}` → `{url}`; the browser goes to
  the provider and back to `/v1/auth/callback/<provider>`; with two-step verification on, it lands on `/two-factor`.
- Native: sign in with the platform SDK (Google Sign-In for Android/iOS/desktop, AuthenticationServices on iOS/macOS),
  then `POST /sign-in/social {provider, idToken:{token, nonce?}}` (no Origin, or the desktop origin) → bearer token or
  the two-step answer. The ID token's audience must be one of the configured client ids (Google: web, Android, iOS
  clients in `GOOGLE_CLIENT_IDS`; Apple: the Services ID and `APPLE_APP_BUNDLE_IDS`).
- Linking: Google and Apple vouch for the address, so they join the account with that email. If that account was never
  verified (a possible squatter), its password and sessions are removed first.
- Deleting a Google/Apple-only account needs a session less than 24 h old (no password exists); accounts with a
  password always need it (`PASSWORD_REQUIRED`).

Server settings (deploy.conf + secret files): `GOOGLE_CLIENT_IDS` (web id first, comma-separated) +
`secrets/google_client_secret`; `APPLE_SERVICES_ID`, `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_APP_BUNDLE_IDS` +
`secrets/apple_private_key` (.p8). The Apple client secret is made from the key at start-up (valid 150 days; the
service restarts itself after 140).

Owner console setup:
- Google Cloud → OAuth consent screen (External, `openid email profile`, published) → OAuth client "Web application":
  origin `https://<host>`, redirect `https://<host>/v1/auth/callback/google`. Later: Android client (package name +
  SHA-1 of the signing key) and iOS client (bundle id); add their ids to `GOOGLE_CLIENT_IDS`.
- Apple Developer → Services ID with Sign in with Apple (domain `<host>`, return URL
  `https://<host>/v1/auth/callback/apple`), a Sign in with Apple key (.p8), the app id(s) with the capability; Team ID.
- `<host>` is today's quick-tunnel name: both consoles must be updated whenever it changes. A stable hostname removes
  that step.

## 7. Native app checklist (Windows, macOS, Android, iOS)

1. Store the bearer session token, the trust-device token and nothing else in the OS keystore; never log them.
2. Sign-in: email + password, or the platform's Google / Apple SDK → ID token → `/sign-in/social`. Handle
   `twoFactorRedirect` (code screen, backup code, trust device). Handle `403 EMAIL_NOT_VERIFIED` (verification links
   open in the browser) and `429` with `Retry-After`.
3. Before each gateway call: a gateway token from `GET /token` (Bearer); refresh near `exp` or on `401 token_expired`.
4. `401` from `/token` or `close 4401` on speech: signed out elsewhere → clear content, show Sign in.
5. Settings: devices (`/devices`, `/devices/revoke`), change password, two-step verification, sign out (`/sign-out`),
   sign out everywhere (`/revoke-sessions`), delete account.
6. Desktop webviews send their origin (`tauri://localhost` / `http://tauri.localhost`, already allowed); mobile apps send
   none. Speech WebSocket: subprotocols `verba.v1`, `bearer.<gateway token>`.
