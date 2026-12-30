# Tools for running the test suite against the same programs the image ships.
FROM golang:1.27-alpine3.25
RUN apk add --no-cache sgdisk bird nftables tcpdump busybox-extras make git git-daemon gcc musl-dev
# The test server of Let's Encrypt.
RUN CGO_ENABLED=0 GOBIN=/usr/local/bin go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.8.0
ENV GOFLAGS=-buildvcs=false AXION_NETNS=1
WORKDIR /src
