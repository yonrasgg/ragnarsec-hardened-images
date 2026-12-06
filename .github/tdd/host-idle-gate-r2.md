# Host idle gate r2 — systemd-executor and deleted rootlesskit

Date: 2026-12-04
Scope: protected native qualification hosts (AMD64 and ARM64 agents).

The r1 gate admitted the systemd user manager and PAM/DBus by exact executable.
On the current hosts `(sd-pam)` runs `/usr/lib/systemd/systemd-executor`, not
`/usr/lib/systemd/systemd`. The gate now admits both pinned systemd binaries for
that role while keeping the exact UID/PID/PPID/cgroup/name checks.

The AMD64 host also had a running `/usr/bin/rootlesskit (deleted)` after a package
replacement. The gate correctly rejected it as an unverified orphan; the
rootless Docker user service was restarted so the process uses the current
`/usr/bin/rootlesskit`. No user manager or session bus was stopped.

Validation:
- ARM64: fixed `host_qualifier.py` with `{}` rejects `invalid-seal-envelope`
  after the idle gate passes.
- The AMD64 host: same negative result after the rootless Docker restart.
- The protected controller release pin was updated to the r2 hash.

This note records the operational gate correction; it does not authorize a
promotion or emit a check.
