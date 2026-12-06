# Rootless Docker PATH for the isolated qualification child

Date: 2026-12-05
Scope: the AMD64 (linux/amd64) and ARM64 (linux/arm64) qualification hosts.

The isolated child runs with `PATH=/usr/bin:/bin`. `dockerd-rootless.sh` starts
rootlesskit and then `nsenter ... sysctl -w net.ipv4.ip_forward=1`; `sysctl` and
`iptables` live in `/usr/sbin`, so the exec failed with
`nsenter: failed to execute sysctl: No such file or directory` and the daemon
exited 127 (`isolated-execution-failed`, build 8).

Each host now starts the daemon through a root-owned wrapper,
`/usr/local/lib/ragnarsec-pr-controller/dockerd-rootless-path.sh`, which exports
`PATH=/usr/bin:/bin:/usr/sbin:/sbin` and execs the unchanged
`/usr/bin/dockerd-rootless.sh`. `native.json` points `dockerd_rootless` at the
wrapper; the previous file is preserved under
`/var/backups/ragnarsec-pr-controller/`. Wrapper SHA-256:
`88d132aba537be6460c12fbbc5a2145f35a6cdcb2176fd2b7c025963e0ea3d7d`.

This note records the host configuration correction; it authorizes no promotion
and emits no check. Pinned release files are unchanged.
