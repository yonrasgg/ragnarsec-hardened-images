# Isolated qualification workdir and umask

Date: 2026-12-05
Scope: protected native qualification hosts (`odin`, `jenkins-arm64-pilot`).

The protected host broker creates the per-run work directory with
`mkdir(mode=0o710)` and then gives it to `root:1210`. Under the pipeline umask
`0077`, the resulting directory was `0700`, so the dedicated UID 1210 could not
traverse it or read `request.json`. The isolated child exited before printing
the limits handshake, and the broker reported
`isolated-limit-handshake-closed`.

The broker now applies `work.chmod(0o710)` after `mkdir` and `chown`, matching
the installer's directory handling. The same transient unit and request then
produce `engine=ok` and `limits=ok` with controllers
`cpu,cpuset,io,memory,pids`.

This note records the permission correction; it does not authorize a promotion
or emit a check. The idle gate r3e remains the control-plane allowance already
validated on both hosts.
