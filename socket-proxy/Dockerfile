FROM haproxy:3.5.1-alpine@sha256:41d4b184a81d499ecd2fbb5cd3e268a7c93d7c0a4398c26133e1efada4766cd4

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
      org.opencontainers.image.base.name="haproxy:3.5.1-alpine" \
      org.opencontainers.image.base.digest="sha256:41d4b184a81d499ecd2fbb5cd3e268a7c93d7c0a4398c26133e1efada4766cd4"

COPY --chown=0:0 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --chown=0:0 haproxy.cfg /usr/local/etc/haproxy/haproxy.cfg.template
COPY --chown=0:0 LICENSE.txt NOTICE.txt /usr/share/doc/ragnarsec-socket-proxy/
USER 0:0

# Apply pinned Alpine security fixes to the packages inherited from HAProxy.
RUN printf '%s\n' \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
        > /etc/apk/repositories \
    && apk add --no-cache libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 \
    busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13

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
