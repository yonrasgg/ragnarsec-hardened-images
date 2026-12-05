# Protected contract sandbox identity

Date: 2026-12-05
Scope: protected native qualification hosts (`odin`, `jenkins-arm64-pilot`).

The protected contract suite runs inside `bwrap --unshare-all` with uid 0 mapped
into a private user namespace. The sandbox mounted `/etc` empty, so `getpwuid(0)`
found no entry and OpenSSH refused to create the Ed25519 fixtures used by 47
contract tests (`No user exists for uid 0`, exit status 255). The protected
source gate still passed (`source.json: result=pass`); only the contract stage
failed.

`protected_controls.py` now binds the host `/etc/passwd`, `/etc/group` and
`/etc/nsswitch.conf` read-only into the sandbox. Re-running the same flags gives
`KEYGEN_RC=0` and `pwd.getpwuid(0)` resolves to `root`; the installed control
runner is `70f6f1ffe957240ab0a21c85de7061e144e93207d3a79473b3f5ff0a51f428fe`.

This note records the sandbox identity correction; it does not authorize a
promotion or emit a check. The r3f workdir permission and idle gate r3e
allowances recorded earlier are unchanged.
