FROM haproxy:3.5.0-alpine@sha256:41a4f3b35868f48abfb9627e7a4d488da2b81874a3c9d2e53b0d3493a09e31a1

# Upstream source: Tecnativa/docker-socket-proxy commit
# 2e118a0c0c66e1831f68b7afd6d49ad3e2f96b5d (Apache-2.0; see LICENSE.txt).

ARG BUILD_DATE
ARG VERSION
ARG VCS_REF
ARG SOURCE_DATE_EPOCH

LABEL org.opencontainers.image.source="https://github.com/yonrasgg/ragnarsec-hardened-images" \
      org.opencontainers.image.description="Hardened Docker socket proxy (group allowlist, rootless socket access)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.base.name="haproxy:3.4.7-alpine" \
      org.opencontainers.image.base.digest="sha256:5312d37032c079c4937d45ef63758852434351f3b425a3703521fd999837abcf"

COPY --chown=0:0 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --chown=0:0 haproxy.cfg /usr/local/etc/haproxy/haproxy.cfg.template
COPY --chown=0:0 LICENSE.txt NOTICE.txt /usr/share/doc/ragnarsec-socket-proxy/
USER 0:0

# Apply pinned Alpine security fixes to the packages inherited from HAProxy.
RUN apk add --no-cache libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 \
    busybox=1.37.0-r32 busybox-binsh=1.37.0-r32 ssl_client=1.37.0-r32

RUN chmod 0555 /usr/local/bin/docker-entrypoint.sh \
 && chmod 0444 /usr/local/etc/haproxy/haproxy.cfg.template \
    /usr/share/doc/ragnarsec-socket-proxy/LICENSE.txt \
    /usr/share/doc/ragnarsec-socket-proxy/NOTICE.txt \
 && test -n "${SOURCE_DATE_EPOCH}" \
 && test -n "${BUILD_DATE}" \
 && test -n "${VERSION}" \
 && test -n "${VCS_REF}"

ENV SOCKET_PATH=/var/run/docker.sock \
    LOG_LEVEL=info \
    PING=1 \
    VERSION=1 \
    POST=0

EXPOSE 2375
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["haproxy", "-f", "/tmp/haproxy.cfg"]
