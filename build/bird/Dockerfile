# Compiles BIRD with the patches in this directory, see "make bird". The images
# take over the program, everything else is from the package of Alpine.
FROM golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
COPY build/install-packages.sh build/packages.lock /build/
RUN --mount=type=bind,source=cache/apk,target=/cache CACHE=/cache /build/install-packages.sh "bird"
COPY build/bird /build/bird
RUN --network=none --mount=type=bind,source=cache/bird,target=/cache /build/bird/build.sh /cache /bird
