FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54 AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
WORKDIR /app
COPY --from=build /src/dist/headless.mjs ./
USER node
ENV PARLEYPORT_NOTES_DATA=/data
VOLUME /data
EXPOSE 8080
CMD ["node", "headless.mjs"]
