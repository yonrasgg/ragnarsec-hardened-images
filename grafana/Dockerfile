ARG BASE_TAG=latest
ARG GRAFANA_IMAGE=grafana/grafana:13.4.1@sha256:5733544633c2af3000acf7cb689848aaa9a87f8562d15e3f27b3f0f1341263a7

# Prune in a throwaway stage so the removed plugin backends never enter the
# runtime image layer.
FROM ${GRAFANA_IMAGE} AS grafana-src
USER root
RUN for d in cloudwatch grafana-azure-monitor-datasource \
             grafana-postgresql-datasource grafana-pyroscope-datasource \
             influxdb jaeger loki mssql mysql opentsdb stackdriver tempo \
             zipkin; do \
      rm -rf "/usr/share/grafana/data/plugins-bundled/$d"; \
    done
USER 472:0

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

# Grafana OSS comes from the official published image, pinned by the
# manifest-list digest. docker.io is an approved build source; the upstream
# tarball host (dl.grafana.com) is not reachable through the CI egress proxy.
COPY --from=grafana-src /usr/share/grafana /usr/share/grafana

# The published tree keeps upstream ownership; force root ownership and drop
# group/other write. The thirteen bundled backends with stale Go dependencies
# were already pruned in the source stage.
RUN for d in cloudwatch grafana-azure-monitor-datasource \
             grafana-postgresql-datasource grafana-pyroscope-datasource \
             influxdb jaeger loki mssql mysql opentsdb stackdriver tempo \
             zipkin; do \
      if [ -e "/usr/share/grafana/data/plugins-bundled/$d" ]; then \
        echo "bundled backend still present: $d" >&2; exit 1; \
      fi; \
    done && \
    chown -R root:root /usr/share/grafana && \
    chmod -R go-w /usr/share/grafana && \
    ln -sf /usr/share/grafana/bin/grafana /usr/bin/grafana && \
    cp /usr/share/grafana/conf/sample.ini /etc/grafana.ini && \
    mkdir -p /var/lib/grafana/plugins /var/log/grafana /etc/grafana && \
    chown -R ragnarsec:ragnarsec /var/lib/grafana /var/log/grafana /etc/grafana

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
