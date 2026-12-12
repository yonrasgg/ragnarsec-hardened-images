# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Upstream Arcane (BSD-3-Clause upstream; wrapper GPL-3.0).
# Digest pinned to the reviewed multi-arch index; patching means moving to a new
# upstream digest and re-scanning. Upstream is a shell-less distroless runtime.
FROM ghcr.io/getarcaneapp/manager:v3.3.1@sha256:b5cb7e1428f6a17a135c89374844c307daebba3029c366625e18723c15738f84

ARG BUILD_DATE=1970-01-01T00:00:00Z
ARG VCS_REF=local
ARG VERSION=dev

LABEL org.opencontainers.image.source="https://github.com/yonrasgg/ragnarsec-hardened-images" \
      org.opencontainers.image.description="Hardened Arcane wrapper (Docker management UI, non-root runtime contract)" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.opencontainers.image.url="https://github.com/yonrasgg/ragnarsec-hardened-images/tree/main/arcane" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="RagnarSec"

# The wrapper pins a non-root runtime identity. Upstream starts as 0:0 and drops
# to PUID/PGID; this wrapper overrides that and runs as 1000:1000. The data
# volume must be owned by that identity. There is no shell or package manager,
# so patching means moving the pinned upstream digest and re-scanning.
USER 1000:1000

# The upstream compose contract uses this health command. Exec form is required
# because the runtime has no shell.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/app/arcane", "health", "--timeout", "2s"]

EXPOSE 3552

# Entrypoint and CMD are inherited from upstream on purpose: /app/arcane is part
# of the reviewed image interface.
