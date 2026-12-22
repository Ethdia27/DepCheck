# syntax=docker/dockerfile:1
# Targets: `server` (default; API, dashboard and worker) and `cli`.
FROM node:24-alpine AS build
WORKDIR /build
RUN corepack enable
# Dependencies change less often than code, so they get a layer of their own.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm fetch
COPY . .
RUN pnpm install --offline --frozen-lockfile \
  && pnpm exec tsc -b \
  && pnpm --filter @depcheck/dashboard run bundle
# Injecting makes `deploy` install exactly what the lockfile says.
RUN pnpm --config.inject-workspace-packages=true --filter @depcheck/server deploy --offline --prod /out/server \
  && pnpm --config.inject-workspace-packages=true --filter @depcheck/cli deploy --offline --prod /out/cli

FROM node:24-alpine AS base
ENV NODE_ENV=production DEPCHECK_CACHE_DIR=/cache
RUN mkdir /cache && chown node:node /cache
VOLUME /cache
USER node

FROM base AS cli
COPY --from=build /out/cli /opt/depcheck
WORKDIR /project
ENTRYPOINT ["node", "/opt/depcheck/dist/bin.js"]
CMD ["scan"]

FROM base AS server
COPY --from=build /out/server /opt/depcheck
WORKDIR /opt/depcheck
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s \
  CMD ["node", "-e", "fetch(`http://127.0.0.1:${process.env.PORT || 3000}/healthz`).then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
ENTRYPOINT ["node", "dist/main.js"]
