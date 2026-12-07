# TranslateApp gateway. Node 24 runs the TypeScript sources directly (type stripping), so there is no build step.
# Pinned by digest (multi-arch index, resolved 2026-12-07); bump deliberately.
FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
# npm is only needed to install; removing it drops its bundled packages (e.g. node-tar CVEs) from the runtime image.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /root/.npm
COPY src ./src
COPY contract ./contract
USER node
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --start-interval=2s CMD wget -qO- "http://127.0.0.1:${PORT:-8787}/healthz" || exit 1
# Secrets come from the platform at runtime as files: OLLALINK_API_KEY_FILE, GATEWAY_TOKEN_SECRET_FILE, DATABASE_URL_FILE.
CMD ["node", "src/server.ts"]
