# Compiles the programs of NAT64, see "make nat64".
FROM golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
COPY build/install-packages.sh build/packages.lock /build/
RUN --mount=type=bind,source=cache/apk,target=/cache CACHE=/cache /build/install-packages.sh "nat64"
