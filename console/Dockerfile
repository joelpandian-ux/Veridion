FROM node:22-alpine AS build
WORKDIR /app
ARG NEXT_PUBLIC_UECP_API_URL=http://localhost:8443
ARG NEXT_PUBLIC_UECP_DEV_LOGIN=false
ARG NEXT_PUBLIC_OIDC_AUTHORITY=
ARG NEXT_PUBLIC_OIDC_CLIENT_ID=
ENV NEXT_PUBLIC_UECP_API_URL=$NEXT_PUBLIC_UECP_API_URL \
    NEXT_PUBLIC_UECP_DEV_LOGIN=$NEXT_PUBLIC_UECP_DEV_LOGIN \
    NEXT_PUBLIC_OIDC_AUTHORITY=$NEXT_PUBLIC_OIDC_AUTHORITY \
    NEXT_PUBLIC_OIDC_CLIENT_ID=$NEXT_PUBLIC_OIDC_CLIENT_ID
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
EXPOSE 3000
CMD ["node", "server.js"]
