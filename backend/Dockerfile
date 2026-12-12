# Build stage
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json ./
RUN npm install

COPY tsconfig.json ./
COPY src ./src
COPY migrations ./migrations
RUN npm run build

# Runtime stage
FROM node:22-alpine
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=4000
ENV STORAGE_DIR=/app/private_storage

COPY package.json ./
RUN npm install --omit=dev

COPY --from=builder /app/dist ./dist
COPY --from=builder /app/migrations ./migrations

RUN mkdir -p /app/private_storage /app/private_storage/.tmp \
  && chown -R node:node /app/private_storage

USER node
EXPOSE 4000

CMD ["node", "dist/server.js"]
