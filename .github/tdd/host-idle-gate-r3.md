# Host idle gate r3 — Jenkins control-plane allowance

Date: 2026-12-04
Scope: protected native qualification hosts (AMD64 and ARM64 agents).

The r2 gate admitted the systemd user manager, PAM, DBus, the systemd executor,
and the current rootlesskit. The protected pipeline's `sh` step uses
`durable-task`, so its control plane is not always in the qualifier's process
ancestry. The r3 gate now admits, by exact identity, only:

- `sshd-session` for the agent's session scope;
- the Jenkins agent JVM (`java`) with `remoting.jar`/`remoting.args` and the
  agent work directory, or the pinned `ragnarsec-*-agent.service` cgroup;
- the durable-task `sh` wrapper under the agent workspace;
- `sleep`/`touch`/`cp` children of that durable wrapper (PPID-bound).

The checks keep UID, executable, cgroup, PPID and command-line pins. No user
manager or session bus is stopped, and a shell outside the agent durable
workspace is still rejected.

Validation:
- the AMD64 host and the ARM64 pipeline `sh` with `{}`: `invalid-seal-envelope` after idle.
- The same negative result is required before any protected execution.

This note records the gate correction; it does not authorize a promotion or
emit a check.
