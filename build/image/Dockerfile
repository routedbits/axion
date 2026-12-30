# Everything that is needed to build the image. Versions follow this Alpine
# release, which tracks upstream BIRD.
FROM golang:1.27-alpine3.25
RUN apk add --no-cache squashfs-tools grub grub-bios grub-efi xorriso mtools dosfstools e2fsprogs kmod cpio xz qemu-img busybox-static
ENV GOFLAGS=-buildvcs=false CGO_ENABLED=0
WORKDIR /src
