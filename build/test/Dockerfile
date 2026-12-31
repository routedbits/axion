# Tools for running the test suite against the same programs the image ships.
FROM golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
COPY build/install-packages.sh build/packages.lock /build/
RUN --mount=type=bind,source=cache/apk,target=/cache CACHE=/cache /build/install-packages.sh "test"
COPY cache/bin/bird /usr/sbin/bird
# The test server of Let's Encrypt.
RUN CGO_ENABLED=0 GOBIN=/usr/local/bin go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.8.0
ENV GOFLAGS=-buildvcs=false AXION_NETNS=1
WORKDIR /src
