# QEMU and firmware for the end-to-end tests.
FROM golang:1.27-alpine3.25
RUN apk add --no-cache qemu-system-x86_64 qemu-img ovmf squashfs-tools openssh-client
ENV GOFLAGS=-buildvcs=false CGO_ENABLED=0
WORKDIR /src
