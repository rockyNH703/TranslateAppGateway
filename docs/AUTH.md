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
| Windows (Tauri shell, hosted frontend; macOS the same later) | the web cookie: the shell loads the hosted web app, so the page origin is the web origin | the WebView2 profile's cookie store (HttpOnly: never readable by page script; encrypted at rest by Chromium with Windows DPAPI, per user) | as on the web |
| Native clients without the hosted page (today's Android / iOS app) | bearer session token (`token.signature`), from the `set-auth-token` response header of sign-in (the app sends no Origin and no `Sec-Fetch-*`; `tauri://localhost` / `http://tauri.localhost` are allowed too, CORS without credentials) | Android Keystore-backed storage / iOS Keychain (expo-secure-store); never in files or logs | `GET /v1/auth/token` with `Authorization: Bearer <session token>` |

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
| Desktop / Android / iOS sign-in, browser half | `POST /desktop/handoff {challenge, state, port}` or `{challenge, state, target: "android" \| "ios"}` (signed-in web page) → `{redirect}` | §8; `401` signed out, `400 INVALID_REQUEST`; 10 / min |
| Desktop sign-in, app half | `POST /desktop/exchange {code, verifier}` → `{user}` + a new session | §8; `400 INVALID_CODE` (expired, used, wrong verifier); 10 / min |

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
- Desktop (Windows; macOS later): Google refuses embedded webviews, so the app signs in through the system browser
  (§8) with the web flow above; no desktop OAuth client or secret is used, and the app holds none.
- Mobile apps: sign in with the platform SDK (Google Sign-In for Android/iOS, AuthenticationServices on iOS),
  then `POST /sign-in/social {provider, idToken:{token, nonce?}}` (no Origin) → bearer token or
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

## 7. Native app checklist (bearer clients: today's Android / iOS app)

Windows (and macOS later) run the hosted web app in a Tauri shell and follow the web rules (cookies, same origin);
only their browser sign-in (§8) is desktop-specific. The list below is for apps that do not load the hosted page.

1. Store the bearer session token, the trust-device token and nothing else in the OS keystore; never log them.
2. Sign-in: email + password, or the platform's Google / Apple SDK → ID token → `/sign-in/social`. Handle
   `twoFactorRedirect` (code screen, backup code, trust device). Handle `403 EMAIL_NOT_VERIFIED` (verification links
   open in the browser) and `429` with `Retry-After`.
3. Before each gateway call: a gateway token from `GET /token` (Bearer); refresh near `exp` or on `401 token_expired`.
4. `401` from `/token` or `close 4401` on speech: signed out elsewhere → clear content, show Sign in.
5. Settings: devices (`/devices`, `/devices/revoke`), change password, two-step verification, sign out (`/sign-out`),
   sign out everywhere (`/revoke-sessions`), delete account.
6. Mobile apps send no Origin. Speech WebSocket: subprotocols `verba.v1`, `bearer.<gateway token>`. Response headers a
   webview client may read (CORS): `set-auth-token`, `set-two-factor-token`, `set-trust-device-token`, `retry-after`,
   `x-retry-after`.

## 8. Desktop, Android and iOS sign-in through the browser (RFC 8252 loopback, App Link or https callback + RFC 7636 PKCE)

For Google (and anyone who prefers signing in in their browser) the desktop app never shows a provider page itself:
1. The app makes a random `verifier` (43–128 characters of `[A-Za-z0-9-._~]`), `challenge = base64url(SHA-256(verifier))`
   and a random `state` (16–128 of `[A-Za-z0-9_-]`); it listens once on `127.0.0.1:<random port>` (5 minutes) and opens
   `https://<host>/desktop-sign-in?port&challenge&state&provider=google` in the system browser.
2. The page goes straight to Google (`prompt=select_account`: the user picks the account on Google's page) and comes back
   signed in; a sign-in made in that tab for that request hands over without a click (since 2026-12-11, owner: no
   confirmation code). A visitor already signed in any other way must click Continue. `POST /desktop/handoff` → a one-time code (43 characters, 60 s, single use, bound to that
   account and the challenge; stored in the `verification` table) → the browser goes to
   `http://127.0.0.1:<port>/callback?code&state` (never another host or path).
3. The app checks `state`, then `POST /desktop/exchange {code, verifier}`: the code is consumed atomically (a wrong
   verifier spends it too), the verifier must hash to the challenge, and a new session of its own is created for that
   account (audit `desktop_handoff`). In the hosted-frontend shell this request is same-origin, so the session arrives as
   the normal HttpOnly cookie.
Properties: no client secret in the app; an intercepted code is useless without the verifier; the hand-off follows a
user action in the browser (choosing the account at Google, or Continue); the new session appears in Devices and ends
with "sign out everywhere" like any other. Residual risk, accepted: another program on the same PC listening on the
attempt's port while the user is lured into choosing an account (a registered `verba://` link would close it).

**Android (since 2026-12-11).** The Android shell (web repo `mobile-shell/`, docs/ANDROID.md) uses the same two
endpoints with no port: it opens `/desktop-sign-in?target=android&challenge&state&provider=google` in a Chrome Auth Tab
(Custom Tab fallback), and the signed-in page sends `POST /desktop/handoff {challenge, state, target: "android"}` →
`{redirect: "<PUBLIC_ORIGIN>/app/android-callback?code&state"}`. `port` and `target` together, any other `target`, or
neither are `400 INVALID_REQUEST`; the address is built from `PUBLIC_ORIGIN`, never from the request. The return is a
verified Android App Link: the edge serves `/.well-known/assetlinks.json` (static, `deploy/vm/edge.conf.template`:
package `com.verba.translator` and the release certificate's SHA-256; a new signing key or Play App Signing means
adding its fingerprint there), Chrome's Auth Tab checks it before handing the redirect to the app, and the app's
intent filter (`autoVerify`) claims exactly `/app/android-callback`. The app checks `state`, the hosted page (which
holds the verifier) calls `POST /desktop/exchange` same-origin and gets the HttpOnly session cookie. Even an app that
intercepted the link would hold a code it cannot trade. The edge also answers `/healthz` CORS for the shell's bundled
error page (origin `https://localhost`, no credentials).

**iOS (branch `ios-handoff`, not deployed yet).** The iOS shell (web repo `mobile-shell/ios`, docs/IOS.md) does the
same with `target: "ios"`: it opens `/desktop-sign-in?target=ios&challenge&state&provider=google` in an
`ASWebAuthenticationSession` (shares Safari's cookies; iOS 17.4+, the app's minimum) with the https callback
`<host>/app/ios-callback`, and the signed-in page's `POST /desktop/handoff {challenge, state, target: "ios"}` →
`{redirect: "<PUBLIC_ORIGIN>/app/ios-callback?code&state"}`. The session takes that address before Safari loads it and
gives it only to the app that opened the session; iOS allows an https callback only for a domain associated with the
app through the `webcredentials` service, so the edge serves `/.well-known/apple-app-site-association` (static
`application/json`, no redirect; `applinks` for exactly `/app/ios-callback` and `webcredentials`) for the app id in
deploy.conf `IOS_APP_ID=<Team ID>.<bundle id>` (e.g. `ABCDE12345.com.verba.translator`; public, not a secret).
Without `IOS_APP_ID` the file is not served (404) and the iOS app's Google sign-in cannot return; `render_edge`
refuses a malformed value. Apple's CDN caches the file (up to about a day): deploy it before the first TestFlight
build. The same rules as Android apply: fixed path from `PUBLIC_ORIGIN`, `state` checked by the app, the exchange made
same-origin by the hosted page that holds the verifier. The error page's `/healthz` probe comes from origin
`capacitor://localhost` (CORS, no credentials). Owner step: put the Team ID in `IOS_APP_ID` and deploy (`push.sh`).
