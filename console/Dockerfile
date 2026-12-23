FROM node:26-alpine AS build
WORKDIR /app
# Settings are read at runtime (UECP_API_URL, UECP_OIDC_AUTHORITY, UECP_OIDC_CLIENT_ID,
# UECP_OIDC_SCOPE, UECP_DEV_LOGIN on the running container), so nothing
# deployment-specific is baked into the image.
ENV NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM node:26-alpine
LABEL org.opencontainers.image.source=https://github.com/joelpandian-ux/Veridion \
      org.opencontainers.image.description="Veridion governance console" \
      org.opencontainers.image.licenses=LicenseRef-Veridion-Proprietary \
      org.opencontainers.image.vendor="JD Software Pvt Ltd"
WORKDIR /app
ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0 NEXT_TELEMETRY_DISABLED=1
# The server needs only node: drop npm, npx and corepack (and their bundled
# dependencies, which scanners flag) and pick up Alpine security fixes.
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
 && addgroup -g 10001 -S console && adduser -u 10001 -S -G console -H console
COPY --from=build --chown=10001:10001 /app/.next/standalone ./
COPY --from=build --chown=10001:10001 /app/.next/static ./.next/static
USER 10001
EXPOSE 3000
CMD ["node", "server.js"]
