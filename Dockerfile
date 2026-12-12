FROM node:22-alpine

WORKDIR /app

ENV NODE_ENV=production \
    PORT=3090 \
    HOST=0.0.0.0

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY server.mjs ./
COPY lib ./lib
COPY public ./public
COPY scripts ./scripts

RUN chown -R node:node /app
USER node

EXPOSE 3090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/api/health >/dev/null 2>&1 || exit 1

CMD ["node", "server.mjs"]
