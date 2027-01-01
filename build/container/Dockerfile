# The router as a container image, for labs. Build it with "make container".
# It needs the capabilities NET_ADMIN and NET_BROADCAST, the latter for BIRD.
FROM golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY docs docs
COPY internal internal
ARG VERSION=development
RUN CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /axion ./cmd/axion
COPY build/packages.lock build/
COPY build/bird build/bird
RUN go run ./cmd/axtool sbom /sbom.json "$VERSION" /axion container

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY build/install-packages.sh build/packages.lock /build/
RUN --mount=type=bind,source=cache/apk,target=/cache CACHE=/cache /build/install-packages.sh "container" && rm -r /build && \
	rm /usr/bin/kdig /usr/bin/khost /usr/bin/knsec3hash /usr/bin/knsupdate /usr/bin/kzonesign /usr/sbin/kcatalogprint /usr/sbin/kjournalprint && \
	addgroup -S axion && adduser -S -D -H -h / -s /sbin/nologin -G axion axion
# With our patches, see build/bird.
COPY cache/bin/bird /usr/sbin/bird
COPY build/image/rootfs/etc/sysctl.d/network.conf /etc/sysctl.d/network.conf
COPY --from=build /axion /usr/bin/axion
COPY --from=build /sbom.json /usr/share/axion/sbom.json
# GitHub shows the image with this repository, and gives the same people access.
LABEL org.opencontainers.image.source="https://github.com/routedbits/axion"
VOLUME /config
EXPOSE 22 8443
HEALTHCHECK --interval=10s --start-period=10s CMD ["axion", "show", "bgp"]
ENTRYPOINT ["/usr/bin/axion"]
CMD ["container"]
