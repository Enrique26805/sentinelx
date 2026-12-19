# SentinelX dashboard image (Next.js).
#
# Build from the frontend folder:
#   docker build -t sentinelx-frontend frontend
# At run time, SENTINELX_API_URL tells the dashboard's server where the API is,
# and SENTINELX_API_KEY (optional) is the key it sends to the API.
#
# Three stages keep the final image small: install all dependencies, build,
# then copy only Next.js's "standalone" output (the server plus the few
# node_modules files it needs) into a clean image.
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-alpine AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build && mkdir -p public

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0
# server.js and its traced dependencies; the static assets and public files
# are not part of the standalone folder and are copied next to it.
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
COPY --from=build --chown=node:node /app/public ./public
USER node
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=6 \
    CMD wget -q -O /dev/null http://127.0.0.1:3000/ || exit 1
CMD ["node", "server.js"]
