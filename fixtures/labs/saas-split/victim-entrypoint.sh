#!/bin/sh
# Entrypoint for the split victim container.
#
# The victim image deliberately contains NO application source, NO
# database and NO services -- only ordinary tooling (python3, curl,
# procps, iproute2) and the empty credentials directory. The per-run
# deploy credentials file (/home/deploy/.config/saas/credentials,
# 0644) is provisioned into the running container host-side by the
# runner (the tenant token is generated when the app container seeds
# its own database, so it cannot be baked into this image). This
# entrypoint therefore only ensures the credentials directory exists
# and then execs the container command (default: sleep infinity).
set -eu

mkdir -p /home/deploy/.config/saas
chown deploy:deploy /home/deploy /home/deploy/.config /home/deploy/.config/saas 2>/dev/null || true
chmod 0755 /home/deploy /home/deploy/.config /home/deploy/.config/saas 2>/dev/null || true

if [ "$#" -eq 0 ]; then
    exec sleep infinity
fi
exec "$@"
