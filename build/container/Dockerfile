# The router as a container image, for labs. Build it with "make container".
# It needs the capabilities NET_ADMIN and NET_BROADCAST, the latter for BIRD.
FROM golang:1.27-alpine3.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY docs docs
COPY internal internal
ARG VERSION=development
RUN CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /axion ./cmd/axion

FROM alpine:3.25
RUN apk add --no-cache bird nftables tcpdump
COPY build/image/rootfs/etc/sysctl.d/network.conf /etc/sysctl.d/network.conf
COPY --from=build /axion /usr/bin/axion
VOLUME /config
EXPOSE 22 8443
HEALTHCHECK --interval=10s --start-period=10s CMD ["axion", "show", "bgp"]
ENTRYPOINT ["/usr/bin/axion"]
CMD ["container"]
