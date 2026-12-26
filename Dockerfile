FROM node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS builder

WORKDIR /app

COPY ./package.json /app/package.json
COPY ./pnpm-lock.yaml /app/pnpm-lock.yaml
COPY ./pnpm-workspace.yaml /app/pnpm-workspace.yaml

RUN npm install --global "$(node -p 'require("./package.json").packageManager.split("+")[0]')"

RUN pnpm install --prod --frozen-lockfile

RUN mkdir -p /empty

FROM gcr.io/distroless/nodejs26-debian13:nonroot@sha256:1999add58ac3e8267655ac284abb7a518edd4bc39c2d41fa77beb50844421661

WORKDIR /app

COPY --from=builder /app/node_modules /app/node_modules
COPY ./package.json /app/package.json
COPY ./tsconfig.json /app/tsconfig.json
COPY ./src /app/src
# new named volumes inherit this ownership, so that nonroot can write to them
COPY --from=builder --chown=nonroot:nonroot /empty /var/lib/oidc/db

ENV NODE_ENV=production

USER nonroot
EXPOSE 3000/tcp
HEALTHCHECK --interval=5s --timeout=3s \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://localhost:3000/healthz').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]

# - /app – application source (.ts, type-stripped at runtime) + node_modules
# - /var/lib/oidc/config – per-host config files imported dynamically by src/index.ts
# - net, naturally
# - /var/lib/oidc/db – SQLite database directory (incl. journal files), SQLITE_PATH must be inside it
ENTRYPOINT [ \
  "/nodejs/bin/node", \
  "--permission", \
  "--allow-fs-read=/app", \
  "--allow-fs-read=/var/lib/oidc/config", \
  "--allow-fs-read=/var/lib/oidc/db", \
  "--allow-fs-write=/var/lib/oidc/db", \
  "--allow-net", \
  "src/index.ts" \
]
