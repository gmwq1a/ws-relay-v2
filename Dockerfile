FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY relay.js ./
ENV PORT=8080 DAILY_LIMIT_GB=0.3 MAX_CONNS_PER_IP=5 MAX_CONNS_TOTAL=20 TRUST_PROXY=1 IDLE_SECONDS=300
EXPOSE 8080
USER node
CMD ["node","relay.js"]
