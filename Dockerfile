# ParleyPort keeps no state except, in domain mode, its Let's Encrypt
# certificates, so the only volume is the certificate cache.

FROM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
# .dockerignore keeps .git out, so -version knows the commit only from here.
ARG COMMIT=
RUN CGO_ENABLED=0 go build \
      -ldflags="-s -w -X github.com/junkerderprovinz/parleyport/internal/buildinfo.Version=${VERSION} -X github.com/junkerderprovinz/parleyport/internal/buildinfo.Commit=${COMMIT}" \
      -o /out/parleyport ./cmd/parleyport
# The relay takes 443 as 99:100, which Docker allows any user and an LXC such as
# Proxmox does not. COPY --from below keeps the capability.
RUN apk add --no-cache libcap-setcap \
 && setcap cap_net_bind_service=+ep /out/parleyport

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# The upgrade takes the security fixes published since the base image was built.
RUN apk upgrade --no-cache

# 99:100 is nobody:users on Unraid, the owner of everything under appdata, so
# the certificate cache stays writable without a chown.
RUN apk add --no-cache ca-certificates \
 && adduser -D -H -u 99 -G users parley \
 && mkdir -p /var/lib/parleyport/certs \
 && chown -R 99:100 /var/lib/parleyport
COPY --from=build /out/parleyport /usr/local/bin/parleyport

LABEL homepage.group="Network" \
      homepage.name="ParleyPort" \
      homepage.icon="https://raw.githubusercontent.com/junkerderprovinz/unraid-apps/main/parleyport/icon.png?v=3" \
      homepage.description="Relay for apps that pair their instances" \
      glance.name="ParleyPort" \
      glance.icon="https://raw.githubusercontent.com/junkerderprovinz/unraid-apps/main/parleyport/icon.png?v=3" \
      glance.description="Relay for apps that pair their instances"

# Plain HTTP on 8760, or TLS on 443 once PARLEYPORT_DOMAIN is set. The TLS
# listener only answers its own domain, so there the health check settles for
# the port being open. The same port on UDP answers STUN, which members ask
# for their public address before they link directly.
EXPOSE 8760 443 8760/udp 443/udp
VOLUME /var/lib/parleyport

USER 99:100
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:8760/health >/dev/null 2>&1 || nc -z 127.0.0.1 443 || exit 1
ENTRYPOINT ["/usr/local/bin/parleyport"]
