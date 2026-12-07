# TranslateApp gateway. Node 24 runs the TypeScript sources directly (type stripping), so there is no build step.
FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY src ./src
COPY contract ./contract
USER node
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8787/healthz || exit 1
# Secrets (OLLALINK_API_KEY or OLLALINK_API_KEY_FILE, GATEWAY_TOKEN_SECRET) come from the platform at runtime.
CMD ["node", "src/server.ts"]
