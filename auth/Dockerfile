# Verba account service (Better Auth). Same pinned base as the gateway; Node 24 runs the TypeScript sources directly.
FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
# npm is only needed to install; removing it drops its bundled packages from the runtime image.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /root/.npm
COPY src ./src
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --start-interval=2s CMD wget -qO- "http://127.0.0.1:${PORT:-3000}/healthz" || exit 1
# Secrets come as files: BETTER_AUTH_SECRET_FILE, AUTH_DATABASE_URL_FILE, TURNSTILE_SECRET_KEY_FILE, RESEND_API_KEY_FILE.
CMD ["node", "src/main.ts"]
