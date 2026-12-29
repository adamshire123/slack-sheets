FROM docker.io/library/node:22-bookworm-slim

ENV NODE_ENV=production

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY index.js security.js ./

RUN mkdir /data && chown node:node /data
USER node

# The app stores tokens.duckdb relative to the working directory, so running from
# /data keeps it on the volume while the code in /app stays read-only to the app.
WORKDIR /data

EXPOSE 3000
CMD ["node", "/app/index.js"]
