# TranslateApp gateway

The one backend both TranslateApp clients use: web, Windows and macOS (`F:\TanslateAppWebWinMacos`) and
Android and iOS (`F:\TranslateAppAndroidIOS`). It holds the OllaLink partner key server-side and exposes one
contract, `contract/api.ts`, that both clients code against.

```
clients ── HTTPS / WSS (short-lived bearer token) ──> gateway ── partner key ──> OllaLink
```

| Route | Purpose | OllaLink model |
| --- | --- | --- |
| `POST /v1/session` | Per-install session token (HS256, 15 min) | none |
| `GET /v1/languages` | Merged capabilities per language | none |
| `POST /v1/translate` (+ SSE) | Translation, number check | Tencent Hy-MT3-7B FP8 |
| `GET /v1/tts/voices`, `POST /v1/tts` | Speech, routed by language to the default voice or design | Gradium Phonon, Paradee, Zyphra, Maya 2, VoxCPM2 (design) |
| `WS /v1/asr/realtime` | Live speech-to-text while speaking (16 kHz PCM16) | NVIDIA Nemotron 3.5 ASR Streaming 0.6B |
| `GET /healthz` | Liveness | none |

## Run

Requirements: Node.js 24 or newer.

```bash
npm install
cp .env.example .env   # fill in OLLALINK_API_KEY and GATEWAY_TOKEN_SECRET
npm run dev            # http://localhost:8787
npm test               # unit + relay tests (no network)
npm run test:live      # real OllaLink calls through the running gateway
```

## Security

- The partner key is read from the environment (or `OLLALINK_API_KEY_FILE`) and is only ever sent to OllaLink.
  It never appears in responses or logs (verified by the tests and the live test).
- Clients authenticate with short-lived tokens from `POST /v1/session`. Tokens are bound to a per-install
  `client_id` and the platform. There are no user accounts yet; adding an identity provider replaces only that route.
- Rate limits per IP and per client; one live ASR session per client; a global ASR cap below the provider's 48
  shared sessions; request size limits; CORS only for configured origins; idle and maximum-duration limits on ASR.
- Logs are JSON lines without secrets, tokens, audio or user text.
- Limits are in-memory, so run a single instance, or move `RateLimiter` to a shared store before scaling out.

## Deploy

Build the image and run it behind TLS (any container host):

```bash
docker build -t translateapp-gateway .
docker run -p 8787:8787 -e OLLALINK_API_KEY=... -e GATEWAY_TOKEN_SECRET=... -e ALLOWED_ORIGINS=https://your-web-app translateapp-gateway
```

Behind a reverse proxy set `TRUST_PROXY_HOPS` to the number of proxies that append to `X-Forwarded-For` (one TLS
proxy = 1); the gateway then takes the address your proxy recorded, never the client-supplied left end. WebSocket upgrades must be allowed on `/v1/asr/realtime`.

## Abuse and cost controls

Anyone can mint a session (`client_id` is chosen by the client), so the limits that bind an attacker are per IP and
global: per-IP rate limits on sessions, requests, TTS and ASR connects; at most `ASR_SOCKETS_PER_IP` open speech
sockets per IP; audio accepted at up to 1.5x real time; and hourly provider budgets (`TRANSLATE_CHARS_PER_HOUR`,
`TTS_CHARS_PER_HOUR`) after which the gateway answers `503 busy`. Each address also has its own hourly share
(`TRANSLATE_CHARS_PER_IP_PER_HOUR`, `TTS_CHARS_PER_IP_PER_HOUR`, answered with 429), so one address cannot spend the
global budget and lock everyone else out, and each client (session `client_id`) its own share of that
(`TRANSLATE_CHARS_PER_CLIENT_PER_HOUR`, `TTS_CHARS_PER_CLIENT_PER_HOUR`, 429), so one user behind a shared NAT cannot
use up the address's share. A `budget exhausted` warning in the logs is the alert
to act on. Rejected requests (401/403/413/429) are logged with a keyed fingerprint of the address, never the address.
Strong per-device limits need platform attestation (Play Integrity, App Attest, reCAPTCHA Enterprise / App Check on
web) before `/v1/session` issues a token: an owner decision for production.

## Latency and caching

- Identical translations (same source or auto, target and text) and identical TTS requests (voice, format, language,
  design instructions, text) are answered from a bounded in-memory LRU for 24 h: translations up to 5000 entries / 8 MB,
  audio up to 32 MB (only clips under 1 MB). A hit still needs a valid token and passes the per-minute rate limits, but
  calls no provider and spends no hourly budget. Concurrent identical translations share one provider call; one caller
  leaving does not cancel it for the others. Keys are SHA-256 hashes; text and audio are never written to disk or logs.
- Speech sessions take a pre-opened provider socket from a small warm pool (`ASR_WARM_POOL`, default 1), skipping the
  TCP + TLS + upgrade + `session.created` round trips; each socket serves one session only and counts toward
  `MAX_ASR_SESSIONS`. See INFRASTRUCTURE.md §7.
- The language catalog loads at startup and refreshes in the background every 5 minutes (TTL 10), so no request waits
  for the ~800 ms catalog round trip.
- `Server-Timing: gw;dur=<ms>, provider;dur=<ms>` on translate (JSON and SSE), TTS and languages (exposed to allowed
  browser origins): `gw` is the gateway's time until the headers, `provider` the provider's share of it (the whole
  answer for JSON, time to first byte for SSE and audio; 0 on a cache hit). The request log line carries the same
  `upstream_ms` and `cache` (`hit`, `shared`, `miss`).
- `npm run loadtest` drives the real gateway against a local mock provider (no network); see INFRASTRUCTURE.md §19.

## Product specification
Scope, features, status and design for all five clients live in the master repo: PROJECT_SPEC.md and DESIGN_SYSTEM.md in
[TranslateAppWebWinMacos](https://github.com/rockyNH703/TranslateAppWebWinMacos). The wire contract is `contract/api.ts` here.
