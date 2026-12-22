FROM node:22-alpine AS client
WORKDIR /app
COPY client/package*.json ./
RUN npm install
COPY client .
RUN npm run build

FROM node:22-alpine
WORKDIR /app/server
COPY server/package*.json ./
RUN npm install --omit=dev
COPY server .
COPY --from=client /app/dist ../client/dist
ENV NODE_ENV=production
USER node
EXPOSE 5000
CMD ["node", "index.js"]
