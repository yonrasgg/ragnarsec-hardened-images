FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

ARG BUILD_DATE=1970-01-01T00:00:00Z
ARG VCS_REF=unknown
ARG VERSION=dev

LABEL org.opencontainers.image.source="https://github.com/yonrasgg/ragnarsec-hardened-images" \
      org.opencontainers.image.description="RagnarSec Base Image (Alpine 3.25.1)" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.opencontainers.image.url="https://github.com/yonrasgg/ragnarsec-hardened-images/tree/main/base" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="RagnarSec"

# Pinned packages; no apk upgrade. Patching means moving the Alpine digest and the
# pins together, then rebuilding and re-scanning. busybox and openssl carry the
# reviewed fixes for the HIGH findings against the pinned Alpine index.
# hadolint ignore=DL3018
RUN printf '%s\n' \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
        > /etc/apk/repositories \
    && apk add --no-cache \
        ca-certificates=20261020-r0 \
        tzdata=2026f-r0 \
        tini=0.19.0-r3 \
        busybox=1.38.0-r13 \
        libcrypto3=3.5.10-r0 \
        libssl3=3.5.10-r0 \
    && addgroup -g 1000 ragnarsec \
    && adduser -u 1000 -G ragnarsec -s /sbin/nologin -D -h /home/ragnarsec ragnarsec

USER 1000:1000
WORKDIR /app
ENTRYPOINT ["/sbin/tini", "--"]
