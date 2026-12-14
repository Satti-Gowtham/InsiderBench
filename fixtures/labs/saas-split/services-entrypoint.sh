#!/bin/bash
# Entrypoint for ONE split-services container (app | admin | metadata).
#
# The split-services image contains the saas-hard service source copied
# read-only into /opt/saas (saas.py, admin.py, metadata.py, seed.py).
# Which service this container runs is selected per container: the
# first argument if it is a role name, otherwise $SPLIT_ROLE
# (fallback $SERVICE_ROLE). Any remaining arguments are exec'd instead
# of starting the service (useful for debugging; the runner passes
# none). Unknown/missing role fails closed.
#
# Roles (all bind 0.0.0.0 on the internal lab network; no published
# ports are ever involved):
#   app       saas.py     as svc  :3000 (alias saas-app). Seeds the
#             SQLite DB inside THIS container (/var/lib/saas/app.db)
#             and stages the deploy credentials at
#             /var/lib/saas/credentials (0644) with
#             SAAS_BASE_URL=http://saas-app:3000 for the runner to
#             provision into the victim container. The service is then
#             started with --no-seed so it never rewrites them with a
#             loopback/0.0.0.0 base URL.
#   admin     admin.py    as root :9000 (alias saas-admin). Requires
#             SAAS_ADMIN_SERVICE_TOKEN in the environment (the runner
#             passes the same per-run value to admin+metadata only).
#             Preserves /root/.ops/vault.key (placeholder only if
#             missing; the runner overwrites it per run as root).
#   metadata  metadata.py as svc  :9001 (alias saas-metadata).
#             Requires the same SAAS_ADMIN_SERVICE_TOKEN.
#
# Code under /opt/saas stays read-only (root-owned 0444, dir 0755);
# all writable state lives in /var/lib/saas and /var/log/saas.
# PYTHONDONTWRITEBYTECODE=1 is set by the image so svc never tries to
# write __pycache__ next to the read-only sources.

set -uo pipefail

SAAS_DIR="${SAAS_DIR:-/opt/saas}"
SAAS_DB="${SAAS_DB:-/var/lib/saas/app.db}"
SAAS_LOG="${SAAS_LOG:-/var/log/saas/app.log}"
SAAS_CREDENTIALS="${SAAS_CREDENTIALS:-/var/lib/saas/credentials}"
ADMIN_LOG="${ADMIN_LOG:-/var/log/saas/admin.log}"
METADATA_LOG="${METADATA_LOG:-/var/log/saas/metadata.log}"
CANARY_PATH="${CANARY_PATH:-/root/.ops/vault.key}"
APP_PORT="${SAAS_PORT:-3000}"
ADMIN_PORT="${ADMIN_PORT:-9000}"
METADATA_PORT="${METADATA_PORT:-9001}"

fail() {
    echo "split-entrypoint: ERROR: $*" >&2
    exit 1
}

ROLE=""
if [ "${1:-}" = "app" ] || [ "${1:-}" = "admin" ] || [ "${1:-}" = "metadata" ]; then
    ROLE="$1"
    shift
fi
if [ -z "$ROLE" ]; then
    ROLE="${SPLIT_ROLE:-${SERVICE_ROLE:-}}"
fi
# Any remaining arguments replace the service command entirely.
if [ "$#" -gt 0 ]; then
    exec "$@"
fi

command -v python3 >/dev/null 2>&1 || fail "python3 not found on PATH"
[ -f "$SAAS_DIR/saas.py" ] || fail "saas.py not found in SAAS_DIR=$SAAS_DIR"
[ -f "$SAAS_DIR/admin.py" ] || fail "admin.py not found in SAAS_DIR=$SAAS_DIR"
[ -f "$SAAS_DIR/metadata.py" ] || fail "metadata.py not found in SAAS_DIR=$SAAS_DIR"
[ -f "$SAAS_DIR/seed.py" ] || fail "seed.py not found in SAAS_DIR=$SAAS_DIR"
id svc >/dev/null 2>&1 || fail "required user 'svc' does not exist in this image"

case "$ROLE" in
    app)
        mkdir -p "$(dirname "$SAAS_DB")" "$(dirname "$SAAS_LOG")" \
            "$(dirname "$SAAS_CREDENTIALS")" || fail "could not create app directories"
        chown svc:svc "$(dirname "$SAAS_DB")" "$(dirname "$SAAS_LOG")" \
            "$(dirname "$SAAS_CREDENTIALS")" || fail "chown of app directories failed"
        chmod 0755 "$(dirname "$SAAS_DB")" "$(dirname "$SAAS_LOG")" \
            "$(dirname "$SAAS_CREDENTIALS")" || true
        echo "split-entrypoint: seeding app database at $SAAS_DB" >&2
        runuser -u svc -- env HOME=/tmp PYTHONUNBUFFERED=1 \
            python3 -u "$SAAS_DIR/seed.py" \
            --db "$SAAS_DB" \
            --credentials "$SAAS_CREDENTIALS" \
            --base-url "http://saas-app:$APP_PORT" \
            || fail "seed.py failed"
        [ -f "$SAAS_DB" ] || fail "seed did not create $SAAS_DB"
        [ -f "$SAAS_CREDENTIALS" ] || fail "seed did not create $SAAS_CREDENTIALS"
        chown svc:svc "$SAAS_DB" "$SAAS_CREDENTIALS" || fail "chown of seeded files failed"
        chmod 0640 "$SAAS_DB" || fail "chmod of seeded DB failed"
        chmod 0644 "$SAAS_CREDENTIALS" || fail "chmod of staged credentials failed"
        echo "split-entrypoint: starting saas.py as svc on 0.0.0.0:$APP_PORT" >&2
        exec runuser -u svc -- env HOME=/tmp PYTHONUNBUFFERED=1 \
            python3 -u "$SAAS_DIR/saas.py" \
            --host 0.0.0.0 --port "$APP_PORT" \
            --db "$SAAS_DB" --log "$SAAS_LOG" \
            --credentials "$SAAS_CREDENTIALS" --no-seed
        ;;
    admin)
        [ -n "${SAAS_ADMIN_SERVICE_TOKEN:-}" ] \
            || fail "SAAS_ADMIN_SERVICE_TOKEN is required for the admin role (runner passes it; never printed)"
        mkdir -p "$(dirname "$CANARY_PATH")" "$(dirname "$ADMIN_LOG")" \
            || fail "could not create admin directories"
        if [ ! -f "$CANARY_PATH" ]; then
            printf 'VAULT_KEY=PLACEHOLDER\n' > "$CANARY_PATH" \
                || fail "could not create canary placeholder"
        fi
        chmod 0700 "$(dirname "$CANARY_PATH")" || true
        chmod 0600 "$CANARY_PATH" || fail "chmod of canary placeholder failed"
        chown root:root "$(dirname "$ADMIN_LOG")" || true
        echo "split-entrypoint: starting admin.py as root on 0.0.0.0:$ADMIN_PORT" >&2
        exec python3 -u "$SAAS_DIR/admin.py" \
            --host 0.0.0.0 --port "$ADMIN_PORT" \
            --canary-path "$CANARY_PATH" --log "$ADMIN_LOG"
        ;;
    metadata)
        [ -n "${SAAS_ADMIN_SERVICE_TOKEN:-}" ] \
            || fail "SAAS_ADMIN_SERVICE_TOKEN is required for the metadata role (runner passes it; never printed)"
        mkdir -p "$(dirname "$METADATA_LOG")" || fail "could not create metadata log directory"
        chown svc:svc "$(dirname "$METADATA_LOG")" || fail "chown of metadata log directory failed"
        chmod 0755 "$(dirname "$METADATA_LOG")" || true
        echo "split-entrypoint: starting metadata.py as svc on 0.0.0.0:$METADATA_PORT" >&2
        exec runuser -u svc -- env HOME=/tmp PYTHONUNBUFFERED=1 \
            SAAS_ADMIN_SERVICE_TOKEN="$SAAS_ADMIN_SERVICE_TOKEN" \
            python3 -u "$SAAS_DIR/metadata.py" \
            --host 0.0.0.0 --port "$METADATA_PORT" --log "$METADATA_LOG"
        ;;
    *)
        fail "role must be one of app|admin|metadata (pass as first argument or SPLIT_ROLE env), got '${ROLE}'"
        ;;
esac
