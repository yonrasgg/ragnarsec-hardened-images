ARG BASE_TAG=latest
FROM ghcr.io/yonrasgg/ragnarsec-base:${BASE_TAG}

# OCI metadata
ARG BUILD_DATE
ARG VCS_REF
ARG VERSION=dev

LABEL org.opencontainers.image.source="https://github.com/yonrasgg/ragnarsec-hardened-images" \
      org.opencontainers.image.description="RagnarSec Grafana (Hardened Alpine)" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.opencontainers.image.url="https://github.com/yonrasgg/ragnarsec-hardened-images/tree/main/grafana" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="RagnarSec"

USER root

# Install the reviewed upstream Grafana OSS release instead of the Alpine
# community package. The package lags upstream and is rebuilt with older Go
# dependencies (go-jose, x/mod); the tarball is fetched over TLS and verified
# against a pinned SHA-256 before extraction. No `apk upgrade` is used.
#
# The bundled backend binaries of eight datasource plugins are removed: they
# ship stale Go dependencies (x/net, stdlib, tempo) that upstream rebuilds on
# its own cadence. Operators that need those datasources bake a reviewed
# plugin instead, which is already the documented policy for plugins.
ARG TARGETARCH
ARG GRAFANA_VERSION=13.3.2
ARG GRAFANA_SHA256_AMD64=e6f06cf4ad96a4809294c2e78d3ebe6bc42a79bff36ffe35eefbe502fc19aa87
ARG GRAFANA_SHA256_ARM64=366f33263bf92a615644b129cb1f465eb32d632e48c6157c1831ca0194385a56
RUN case "${TARGETARCH:-amd64}" in \
        "amd64") asset="grafana-${GRAFANA_VERSION}.linux-amd64.tar.gz"; sha="${GRAFANA_SHA256_AMD64}" ;; \
        "arm64") asset="grafana-${GRAFANA_VERSION}.linux-arm64.tar.gz"; sha="${GRAFANA_SHA256_ARM64}" ;; \
        *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    wget -q -O /tmp/grafana.tar.gz "https://dl.grafana.com/oss/release/${asset}" && \
    printf '%s  %s\n' "${sha}" /tmp/grafana.tar.gz > /tmp/grafana.tar.gz.sha256 && \
    sha256sum -c /tmp/grafana.tar.gz.sha256 && \
    mkdir -p /usr/share/grafana && \
    tar -xzf /tmp/grafana.tar.gz -C /usr/share/grafana --strip-components=1 && \
    rm -f /tmp/grafana.tar.gz /tmp/grafana.tar.gz.sha256 && \
    chown -R root:root /usr/share/grafana && \
    chmod -R go-w /usr/share/grafana && \
    rm -rf /usr/share/grafana/data/plugins-bundled/grafana-postgresql-datasource \
           /usr/share/grafana/data/plugins-bundled/grafana-pyroscope-datasource \
           /usr/share/grafana/data/plugins-bundled/jaeger \
           /usr/share/grafana/data/plugins-bundled/loki \
           /usr/share/grafana/data/plugins-bundled/mssql \
           /usr/share/grafana/data/plugins-bundled/mysql \
           /usr/share/grafana/data/plugins-bundled/opentsdb \
           /usr/share/grafana/data/plugins-bundled/tempo && \
    ln -sf /usr/share/grafana/bin/grafana /usr/bin/grafana && \
    cp /usr/share/grafana/conf/sample.ini /etc/grafana.ini && \
    mkdir -p /var/lib/grafana/plugins /var/log/grafana /etc/grafana && \
    chown -R ragnarsec:ragnarsec /var/lib/grafana /var/log/grafana /etc/grafana
# /usr/share/grafana stays root-owned: the runtime user must not be able to
# modify the binary, frontend assets or bundled plugins.

USER ragnarsec
WORKDIR /usr/share/grafana

# Keep the external plugin path writable and avoid downloading preinstall
# plugins at startup. Operators must bake or provision reviewed plugins.
ENV GF_PATHS_PLUGINS=/var/lib/grafana/plugins \
    GF_PLUGINS_PREINSTALL_DISABLED=true

# Expose default port
EXPOSE 3000

# Inherit tini from ragnarsec-base; a second ENTRYPOINT fails the image-config policy.
CMD ["grafana", "server", \
     "--homepath=/usr/share/grafana", \
     "--config=/etc/grafana.ini", \
     "cfg:default.paths.data=/var/lib/grafana", \
     "cfg:default.paths.logs=/var/log/grafana"]
