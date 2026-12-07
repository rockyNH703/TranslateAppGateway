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

Set `TRUST_PROXY=true` behind a reverse proxy. WebSocket upgrades must be allowed on `/v1/asr/realtime`.
