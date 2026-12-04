FROM node:24-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:24-alpine
WORKDIR /app
COPY --from=build /src/dist/headless.mjs ./
USER node
ENV PARLEYPORT_NOTES_DATA=/data
VOLUME /data
EXPOSE 8080
CMD ["node", "headless.mjs"]
