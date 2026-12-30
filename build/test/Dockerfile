# Tools for running the test suite against the same programs the image ships.
FROM golang:1.27-alpine3.25
RUN apk add --no-cache sgdisk bird nftables tcpdump busybox-extras make git gcc musl-dev
ENV GOFLAGS=-buildvcs=false AXION_NETNS=1
WORKDIR /src
