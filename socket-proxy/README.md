# Docker socket proxy for Arcane

## Purpose

Expose a restricted Docker API to a manager on a dedicated internal network.

## Build inputs

The recipe pins HAProxy 3.4.7 Alpine and includes the reviewed policy derived
from Tecnativa/docker-socket-proxy. [NOTICE.txt](NOTICE.txt) records the exact
upstream commit and the changes. The image installs both upstream notices in
`/usr/share/doc/ragnarsec-socket-proxy/`.

## Hardening declared

The image starts as UID/GID 1000 and reads `SOCKET_PATH` at runtime. Drop all
capabilities, use a read-only root filesystem, and provide a writable tmpfs
at `/tmp` for the rendered configuration and PID file.

## Patching

Verify new upstream digests and policy changes, then rebuild and rescan both
architectures.

## Controls and evidence

Validate the entrypoint and the embedded license and notices. Use a synthetic
backend to test permitted reads and rejected requests before testing the
socket mapping on a disposable rootless daemon.

No built-image pass is recorded by this recipe definition.

## Using the image

Use a dedicated network with the authorized manager and leave the proxy port
unpublished. Validate the user mapping and socket permissions on the rootless
daemon before applying any deployment-specific user override.

Enable inventory reads with the corresponding environment switches. Keep
`POST=0` for inventory-only use. With `POST=1`, enable only the required
lifecycle switches to start, stop, restart, pause, and unpause existing
containers. Creating or deleting containers, interactive access, and managing
images, networks, or volumes remain outside this policy.

## License

The wrapper uses Apache-2.0. See [LICENSE.txt](LICENSE.txt) and
[NOTICE.txt](NOTICE.txt) for upstream attribution and license terms.
