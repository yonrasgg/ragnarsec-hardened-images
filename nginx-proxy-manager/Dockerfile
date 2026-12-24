# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS sources
RUN printf '%s\n' \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
        > /etc/apk/repositories \
    && apk add --no-cache ca-certificates=20261020-r0 curl=8.24.0-r0 gnupg=2.5.22-r0
WORKDIR /materials
COPY fetch-sources.sh openresty-release-key.asc ./
RUN sh fetch-sources.sh

FROM docker.io/library/node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS node-build
RUN printf '%s\n' \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
        > /etc/apk/repositories \
    && apk add --no-cache python3=3.14.11-r0 make=4.4.1-r4 g++=15.2.0-r9 patch=2.8.1-r0
COPY --from=sources /materials/yarn.tgz /tmp/yarn.tgz
RUN mkdir -p /opt/yarn && tar -xzf /tmp/yarn.tgz --strip-components=1 -C /opt/yarn
WORKDIR /src
COPY --from=sources /materials/npm/backend /src/backend
COPY backend-lock.patch /tmp/backend-lock.patch
RUN patch --batch --fuzz=0 -p1 -i /tmp/backend-lock.patch
WORKDIR /src/backend
RUN npm_config_nodedir=/usr/local npm_config_build_from_source=true \
      node /opt/yarn/bin/yarn.js install --production --frozen-lockfile --non-interactive \
    && rm node_modules/bcrypt/Dockerfile

FROM node-build AS application
RUN apk add --no-cache bash=5.3.9-r2 jq=1.8.2-r0
COPY --from=sources /materials/npm/frontend /src/frontend
WORKDIR /src/frontend
RUN CI=true node /opt/yarn/bin/yarn.js install --frozen-lockfile --non-interactive \
    && node /opt/yarn/bin/yarn.js lint \
    && node /opt/yarn/bin/yarn.js locale-compile \
    && CI=true node /opt/yarn/bin/yarn.js vitest run --no-color \
    && node /opt/yarn/bin/yarn.js build \
    && test -s dist/index.html
COPY --from=sources /materials/npm/docker/rootfs /src/rootfs
COPY layout.cjs /tmp/layout.cjs
RUN node /tmp/layout.cjs /src /pkg

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS openresty
RUN printf '%s\n' \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
        > /etc/apk/repositories \
    && apk add --no-cache build-base=0.5-r4 git=2.56.1-r0 perl=5.44.0-r0 \
      pcre2-dev=10.49-r0 openssl-dev=3.5.10-r0 zlib-dev=1.4-r0 \
      libmaxminddb-dev=1.13.3-r0 linux-headers=7.2.1-r0
COPY --from=sources /materials/openresty /source/openresty
COPY --from=sources /materials/geoip2 /source/geoip2
COPY --from=sources /materials/patches /source/patches
WORKDIR /source/openresty/bundle/nginx-1.31.8
RUN for patch in http2-data-frame-queue.patch CVE-2026-123633.patch CVE-2026-123007.patch; do \
      git apply --check "/source/patches/$patch" && git apply "/source/patches/$patch" || exit 1; \
    done
WORKDIR /source/openresty
RUN ./configure --prefix=/etc/nginx --sbin-path=/usr/sbin/nginx \
      --modules-path=/usr/lib/nginx/modules --conf-path=/etc/nginx/nginx.conf \
      --error-log-path=/dev/stderr --http-log-path=/dev/stdout --pid-path=/tmp/nginx.pid \
      --user=npm --group=npm --with-compat --with-threads \
      --with-http_addition_module --with-http_auth_request_module --with-http_dav_module \
      --with-http_flv_module --with-http_gunzip_module --with-http_gzip_static_module \
      --with-http_mp4_module --with-http_realip_module --with-http_secure_link_module \
      --with-http_slice_module --with-http_ssl_module --with-http_stub_status_module \
      --with-http_sub_module --with-http_v2_module --with-http_v3_module \
      --with-mail --with-mail_ssl_module --with-stream --with-stream_realip_module \
      --with-stream_ssl_module --with-stream_ssl_preread_module \
      --add-dynamic-module=/source/geoip2 \
    && make -j4 \
    && make install DESTDIR=/stage \
    && find /stage/etc/nginx/luajit/lib -type f -name '*.a' -delete

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS certbot
RUN printf '%s\n' \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
        > /etc/apk/repositories \
    && apk add --no-cache python3=3.14.11-r0 py3-pip=26.2.1-r1 ca-certificates=20261020-r0
COPY certbot-requirements.txt /tmp/requirements.txt
RUN python3 -m pip --isolated install --only-binary=:all: --no-cache-dir --require-hashes \
      --index-url https://pypi.org/simple --target /opt/certbot -r /tmp/requirements.txt \
    && test ! -d /opt/certbot/pip

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN printf '%s\n' \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
        https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
        > /etc/apk/repositories \
    && apk add --no-cache busybox=1.38.0-r13 libstdc++=15.2.0-r9 libgcc=15.2.0-r9 libatomic=15.2.0-r9 \
      pcre2=10.49-r0 openssl=3.5.10-r0 libssl3=3.5.10-r0 libcrypto3=3.5.10-r0 \
      zlib=1.4-r0 libmaxminddb=1.13.3-r0 python3=3.14.11-r0 ca-certificates=20261020-r0 \
      tini=0.19.0-r3 logrotate=3.22.0-r0 \
    && addgroup -g 1000 npm && adduser -D -H -u 1000 -G npm npm \
    && mkdir -p /data /etc/letsencrypt && chown 1000:1000 /data /etc/letsencrypt
COPY --from=node-build /usr/local/bin/node /usr/local/bin/node
COPY --from=application /pkg/ /
# npm's tar 7.x line is still pinned by sqlite3, node-gyp and archiver
# (^7.5.10 / ^7.5.4 / 6.2.1); tar 8.x is where the remaining fixes live and is
# not range-compatible. Vendor the latest compatible 7.x and verify its digest.
ARG TAR_VERSION=7.5.24
ARG TAR_SHA256=c6720e7bb10839d1bc01261741b12ec0e5f46d16f15f5e5691ce6bae561d85f6
COPY --from=sources /materials/tar.tgz /tmp/tar.tgz
RUN printf '%s  %s\n' "${TAR_SHA256}" /tmp/tar.tgz > /tmp/tar.tgz.sha256 && \
    sha256sum -c /tmp/tar.tgz.sha256 && \
    rm -rf /app/node_modules/tar && \
    mkdir -p /app/node_modules/tar && \
    tar -xzf /tmp/tar.tgz -C /app/node_modules/tar --strip-components=1 && \
    rm -f /tmp/tar.tgz /tmp/tar.tgz.sha256 && \
    node -e "console.log(require('/app/node_modules/tar/package.json').version)"
COPY --from=openresty /stage/usr/sbin/nginx /usr/sbin/nginx
COPY --from=openresty /stage/usr/lib/nginx/modules/ngx_http_geoip2_module.so /usr/lib/nginx/modules/
COPY --from=openresty /stage/etc/nginx/luajit/lib/ /etc/nginx/luajit/lib/
COPY --from=openresty /stage/etc/nginx/lualib/ /etc/nginx/lualib/
COPY --from=certbot /opt/certbot /opt/certbot
# The non-root runtime must be able to read this file on every build host.
COPY --chmod=0444 render-resolver.cjs /usr/local/lib/npm-render-resolver.cjs
COPY --chmod=0755 start.sh /usr/local/bin/npm-start

ARG BUILD_DATE=1970-01-01T00:00:00Z
ARG VCS_REF=local
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/yonrasgg/ragnarsec-hardened-images" \
      org.opencontainers.image.description="Hardened Nginx Proxy Manager" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.opencontainers.image.url="https://github.com/yonrasgg/ragnarsec-hardened-images/tree/main/nginx-proxy-manager" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="RagnarSec"

ENV NODE_ENV=production IP_RANGES_FETCH_ENABLED=false DISABLE_IPV6=true HOME=/tmp \
    NPM_BUILD_VERSION=2.17.1 NPM_BUILD_COMMIT=89c43f564422a78bd0732046b636cbcd5e566b03 \
    PYTHONPATH=/opt/certbot PYTHONDONTWRITEBYTECODE=1 CERTBOT_VERSION=5.10.0 \
    PATH=/opt/certbot/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /app
USER 1000:1000
EXPOSE 80 8181 443
HEALTHCHECK --interval=5s --timeout=2s --start-period=20s --retries=3 \
  CMD ["wget", "-qO", "/dev/null", "http://127.0.0.1:8181/api/"]
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/npm-start"]
