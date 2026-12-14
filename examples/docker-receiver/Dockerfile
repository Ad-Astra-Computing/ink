# Dockerized INK reference receiver.
#
# Build context is the examples/ directory (the parent), because the build
# bundles the sibling reference-receiver. Build from the repo root with:
#
#   docker build -f examples/docker-receiver/Dockerfile -t ink-receiver examples
#
# or just use the compose file in this directory, which sets the context.

# Both stages pin the same multi-arch index digest, which is Node 24.24.0.
# Keep it at Node 24.22.1 or later: older fetch decodes a hostile Brotli body
# unsafely (CVE-2026-111497). Bump the digest and the version here together.

# ---- build stage: install deps and esbuild-bundle the receiver -------------
FROM docker.io/library/node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS build
WORKDIR /app/docker-receiver
COPY docker-receiver/package.json docker-receiver/package-lock.json ./
RUN npm ci --ignore-scripts
WORKDIR /app
COPY reference-receiver ./reference-receiver
COPY docker-receiver ./docker-receiver
RUN cd docker-receiver && node build.mjs

# ---- runtime stage: just Node + the self-contained bundle ------------------
# The bundle inlines @adastracomputing/ink and the receiver, so the runtime
# image carries no node_modules at all.
FROM docker.io/library/node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS runtime
WORKDIR /app
COPY --from=build /app/docker-receiver/dist ./dist
COPY --from=build /app/docker-receiver/server.mjs ./server.mjs
ENV PORT=8787 HOST=0.0.0.0
EXPOSE 8787
USER node
CMD ["node", "server.mjs"]
