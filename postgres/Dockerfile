# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Base image: Official Postgres 15 Alpine
FROM postgres:15-alpine@sha256:9b8a3e9df409af98166c2faa940273f65a7a09fe4d5639c12027106aaaf3f8c1

# OCI metadata (build-time args populated by CI; defaults for local builds)
ARG BUILD_DATE=1970-01-01T00:00:00Z
ARG VCS_REF=local
ARG VERSION=dev

# Pre-create a searchable directory before copying read-only config files.
RUN install -d -m 0555 /etc/postgresql

# NOTE: GPL-3.0 applies to this wrapper (Dockerfile, configs, scripts) only.
# PostgreSQL itself remains under the PostgreSQL License (permissive, similar to MIT/BSD).
LABEL org.opencontainers.image.source="https://github.com/yonrasgg/ragnarsec-hardened-images" \
      org.opencontainers.image.description="Hardened Postgres 15 Wrapper" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.opencontainers.image.url="https://github.com/yonrasgg/ragnarsec-hardened-images/tree/main/postgres" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="RagnarSec"

# Keep configuration readable by the service without granting write access.
COPY --chmod=0444 conf/postgresql.conf conf/pg_hba.conf /etc/postgresql/

# The base index carries older libxml2 and HIGH-vulnerable busybox/openssl.
# Install the reviewed Alpine fixes explicitly.
# The entrypoint already starts as postgres and does not need gosu.
RUN printf '%s\n' \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
        > /etc/apk/repositories \
    && apk add --no-cache libxml2=2.13.9-r5 busybox=1.38.0-r13 \
        libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 \
    && rm -f /usr/local/bin/gosu

USER postgres

# Use the custom config file
CMD ["postgres", "-c", "config_file=/etc/postgresql/postgresql.conf", "-c", "hba_file=/etc/postgresql/pg_hba.conf"]
