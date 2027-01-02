# The router as a container image, for labs. Build it with "make container".
# It needs the capabilities NET_ADMIN and NET_BROADCAST, the latter for BIRD.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS base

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
COPY build/licenses build/licenses
COPY --from=base /lib/apk/db/installed /base-packages
RUN go run ./cmd/axtool sbom /sbom.json "$VERSION" /axion container && \
	go run ./cmd/axtool licenses /licenses.txt "$VERSION" /axion /base-packages container

FROM base
COPY build/install-packages.sh build/packages.lock /build/
# The users first, with the numbers that they have always had: packages would take the next
# free ones for theirs, and /config outlives an image.
RUN addgroup -S -g 102 bird && adduser -S -D -H -h / -s /sbin/nologin -G bird -u 101 bird && \
	addgroup -S -g 103 axion && adduser -S -D -H -h / -s /sbin/nologin -G axion -u 102 axion && \
	for i in 1 2 3 4 5 6 7 8; do addgroup -S -g $((109 + i)) knot$i && adduser -S -D -H -h / -s /sbin/nologin -G knot$i -u $((109 + i)) knot$i; done && \
	addgroup -S -g 118 speedtest && adduser -S -D -H -h / -s /sbin/nologin -G speedtest -u 118 speedtest
RUN --mount=type=bind,source=cache/apk,target=/cache CACHE=/cache /build/install-packages.sh "container" && rm -r /build && \
	rm /usr/bin/kdig /usr/bin/khost /usr/bin/knsec3hash /usr/bin/knsupdate /usr/bin/kzonesign /usr/sbin/kcatalogprint /usr/sbin/kjournalprint
# With our patches, see build/bird.
COPY cache/bin/bird /usr/sbin/bird
COPY build/image/rootfs/etc/sysctl.d/network.conf /etc/sysctl.d/network.conf
COPY --from=build /axion /usr/bin/axion
COPY --from=build /sbom.json /licenses.txt /usr/share/axion/
# GitHub shows the image with this repository, and gives the same people access.
LABEL org.opencontainers.image.source="https://github.com/routedbits/axion"
VOLUME /config
EXPOSE 22 8443
HEALTHCHECK --interval=10s --start-period=10s CMD ["axion", "show", "bgp"]
ENTRYPOINT ["/usr/bin/axion"]
CMD ["container"]
