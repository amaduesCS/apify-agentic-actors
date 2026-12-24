FROM node:22-alpine

WORKDIR /app

COPY actors ./actors
COPY gateway ./gateway
COPY server.json glama.json smithery.yaml LICENSE README.md ./

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8840

EXPOSE 8840

CMD ["node", "gateway/server.mjs"]
