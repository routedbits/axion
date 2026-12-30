# Everything that is needed to build the image. Versions follow this Alpine
# release, which tracks upstream BIRD.
FROM golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
COPY build/install-packages.sh build/packages.lock /build/
RUN --mount=type=bind,source=cache/apk,target=/cache CACHE=/cache /build/install-packages.sh "build boot"
ENV GOFLAGS=-buildvcs=false CGO_ENABLED=0
WORKDIR /src
