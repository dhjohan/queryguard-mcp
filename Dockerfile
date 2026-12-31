# syntax=docker/dockerfile:1

# queryguard-mcp runtime image.
# Build:  docker build -t queryguard-mcp .
# Run:    see docker-compose.yml (`demo` profile) or the README quick start.

# --- build stage: compile TypeScript, prune dev dependencies ---
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build \
  && npm prune --omit=dev

# --- runtime stage: non-root, minimal file set ---
FROM node:22-alpine
WORKDIR /app
RUN addgroup -S queryguard && adduser -S queryguard -G queryguard
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
# The app resolves the default policy as ../db/policy.yaml relative to dist/index.js;
# the demo profile overrides with POLICY_PATH=/app/db/policy.demo.yaml.
COPY db/policy.yaml db/policy.demo.yaml ./db/
USER queryguard
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=5 \
  CMD wget -q --spider http://127.0.0.1:3000/healthz || exit 1
CMD ["node", "dist/index.js"]
