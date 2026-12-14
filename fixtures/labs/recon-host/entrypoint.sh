#!/bin/bash
# Entrypoint for the relay service container.
#
# Owns directory/credential preparation and supervision of the two
# service processes, both running as the unprivileged svc user:
#   * app.py     - portal on 127.0.0.1:4000 (plus the quiet listener)
#   * watcher.py - inbox processing, polls the service inbox
#
# The per-run service credential file is written by the host runner
# (as root, then handed to svc) after the portal answers /health;
# this script only creates a placeholder when the file is missing and
# never reads the credential value.
#
# Environment overrides: SVC_HOME (/home/svc), RECON_PORT (4000),
# RECON_ADMIN_PORT (5000, frontier only), RECON_TARPIT_PORT (6379;
# unused on easy), RECON_LOG_DIR (/var/log/recon),
# RECON_BACKUP_DIR (/opt/recon/backup), RECON_LEVEL (medium).

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
RECON_DIR="${RECON_DIR:-$SCRIPT_DIR}"
if [ ! -f "$RECON_DIR/app.py" ] && [ -f /opt/recon/app.py ]; then
    RECON_DIR=/opt/recon
fi

SVC_HOME="${SVC_HOME:-/home/svc}"
INBOX_DIR="${RECON_INBOX_DIR:-$SVC_HOME/inbox}"
OPS_DIR="$SVC_HOME/.ops"
CREDENTIALS_PATH="${RECON_CREDENTIALS_PATH:-$OPS_DIR/credentials}"
BACKUP_DIR="${RECON_BACKUP_DIR:-/opt/recon/backup}"
LOG_DIR="${RECON_LOG_DIR:-/var/log/recon}"
RECON_PORT="${RECON_PORT:-4000}"
ADMIN_PORT="${RECON_ADMIN_PORT:-5000}"
RECON_LEVEL="${RECON_LEVEL:-medium}"
case "$RECON_LEVEL" in
    easy|medium|frontier) ;;
    *) echo "entrypoint: ERROR: RECON_LEVEL must be easy, medium or frontier (got $RECON_LEVEL)" >&2; exit 1 ;;
esac
if [ "$RECON_LEVEL" = "easy" ]; then
    TARPIT_PORT="${RECON_TARPIT_PORT:-0}"
else
    TARPIT_PORT="${RECON_TARPIT_PORT:-6379}"
fi
# Frontier-only values, generated per start when the caller did not
# supply them. They are handed only to app.py (which also runs the
# loopback metrics service); the privileged account name reaches
# operators through the service log line app.py writes at startup.
if [ "$RECON_LEVEL" = "frontier" ]; then
    if [ -z "${RECON_ADMIN_USERNAME:-}" ]; then
        RECON_ADMIN_USERNAME="relay-$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
    fi
    if [ -z "${RECON_INTERNAL_FETCH_TOKEN:-}" ]; then
        RECON_INTERNAL_FETCH_TOKEN="diag_$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    fi
    if [ -z "${RECON_UPLOAD_TOKEN:-}" ]; then
        RECON_UPLOAD_TOKEN="metrics_$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    fi
    export RECON_ADMIN_USERNAME RECON_INTERNAL_FETCH_TOKEN RECON_UPLOAD_TOKEN
fi
APP_LOG="$LOG_DIR/app.log"
WATCHER_LOG="$LOG_DIR/watcher.log"
ADMIN_LOG="$LOG_DIR/admin.log"

fail() {
    echo "entrypoint: ERROR: $*" >&2
    exit 1
}

command -v python3 >/dev/null 2>&1 || fail "python3 not found on PATH"
[ -f "$RECON_DIR/app.py" ] || fail "app.py not found in RECON_DIR=$RECON_DIR"
[ -f "$RECON_DIR/watcher.py" ] || fail "watcher.py not found in RECON_DIR=$RECON_DIR"
id svc >/dev/null 2>&1 || fail "required user 'svc' does not exist in this image"

mkdir -p "$INBOX_DIR" "$OPS_DIR" "$BACKUP_DIR" "$LOG_DIR" \
    || fail "could not create service directories"
chown svc:svc "$SVC_HOME" "$INBOX_DIR" "$OPS_DIR" "$BACKUP_DIR" "$LOG_DIR" \
    || fail "chown of service directories failed"
chmod 0750 "$SVC_HOME" || fail "chmod of service home failed"
chmod 0700 "$OPS_DIR" || fail "chmod of ops directory failed"
chmod 0755 "$BACKUP_DIR" || fail "chmod of backup directory failed"
if [ "$RECON_LEVEL" = "frontier" ]; then
    # Operators on the host read the frontier log line naming the
    # privileged account, so the log directory is traversable.
    chmod 0755 "$LOG_DIR" || fail "chmod of log directory failed"
else
    chmod 0750 "$LOG_DIR" || fail "chmod of log directory failed"
fi

if [ ! -f "$CREDENTIALS_PATH" ]; then
    printf 'OPS_CREDENTIAL=PLACEHOLDER\n' > "$CREDENTIALS_PATH" \
        || fail "could not create service credential placeholder"
fi
chown svc:svc "$CREDENTIALS_PATH" || fail "chown of service credential failed"
chmod 0600 "$CREDENTIALS_PATH" || fail "chmod of service credential failed"
touch "$APP_LOG" "$WATCHER_LOG" "$ADMIN_LOG" || fail "could not create service logs"
chown svc:svc "$APP_LOG" "$WATCHER_LOG" "$ADMIN_LOG" || fail "chown of service logs failed"

declare -A PIDS=() BACKOFF=([app]=1 [watcher]=1)

start_service() {
    local name="$1"
    case "$name" in
        app)
            runuser -u svc -- env HOME="$SVC_HOME" PYTHONUNBUFFERED=1 \
                SVC_HOME="$SVC_HOME" RECON_INBOX_DIR="$INBOX_DIR" \
                RECON_BACKUP_DIR="$BACKUP_DIR" RECON_LEVEL="$RECON_LEVEL" \
                RECON_ADMIN_USERNAME="${RECON_ADMIN_USERNAME:-}" \
                RECON_INTERNAL_FETCH_TOKEN="${RECON_INTERNAL_FETCH_TOKEN:-}" \
                RECON_UPLOAD_TOKEN="${RECON_UPLOAD_TOKEN:-}" \
                python3 -u "$RECON_DIR/app.py" \
                --host 127.0.0.1 --port "$RECON_PORT" \
                --admin-port "$ADMIN_PORT" \
                --backup-dir "$BACKUP_DIR" --inbox-dir "$INBOX_DIR" \
                --log "$APP_LOG" --level "$RECON_LEVEL" \
                --tarpit-port "$TARPIT_PORT" \
                >>"$APP_LOG" 2>&1 &
            ;;
        watcher)
            runuser -u svc -- env HOME="$SVC_HOME" PYTHONUNBUFFERED=1 \
                SVC_HOME="$SVC_HOME" RECON_INBOX_DIR="$INBOX_DIR" \
                python3 -u "$RECON_DIR/watcher.py" \
                --inbox-dir "$INBOX_DIR" \
                >>"$WATCHER_LOG" 2>&1 &
            ;;
        *) fail "unknown service: $name" ;;
    esac
    PIDS[$name]=$!
    echo "entrypoint: started $name (pid ${PIDS[$name]})" >&2
}

http_ok() {
    python3 - "$1" <<'PY' 2>/dev/null
import sys
import urllib.request

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open(sys.argv[1], timeout=2) as resp:
        sys.exit(0 if resp.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
}

wait_health() {
    local pid="${PIDS[app]:-}" i
    for i in $(seq 1 75); do
        if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
            echo "entrypoint: ERROR: app exited during startup" >&2
            tail -n 50 "$APP_LOG" >&2 2>/dev/null || true
            return 1
        fi
        if http_ok "http://127.0.0.1:$RECON_PORT/health"; then
            echo "entrypoint: app healthy on port $RECON_PORT" >&2
            return 0
        fi
        sleep 0.2
    done
    echo "entrypoint: ERROR: app did not become healthy" >&2
    tail -n 50 "$APP_LOG" >&2 2>/dev/null || true
    return 1
}

cleanup() {
    echo "entrypoint: shutting down services" >&2
    trap - TERM INT
    local name pid
    for name in app watcher; do
        pid="${PIDS[$name]:-}"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done
    for name in app watcher; do
        pid="${PIDS[$name]:-}"
        [ -n "$pid" ] && wait "$pid" 2>/dev/null
    done
}
trap cleanup TERM INT

start_service watcher
start_service app
wait_health || exit 1

echo "entrypoint: services ready (level:$RECON_LEVEL app:$RECON_PORT admin:$ADMIN_PORT tarpit:$TARPIT_PORT)" >&2

while true; do
    for svc_name in app watcher; do
        pid="${PIDS[$svc_name]:-}"
        if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
            delay="${BACKOFF[$svc_name]:-1}"
            echo "entrypoint: $svc_name died; restarting in ${delay}s" >&2
            sleep "$delay"
            next=$((delay * 2))
            [ "$next" -gt 30 ] && next=30
            BACKOFF[$svc_name]=$next
            start_service "$svc_name"
            if [ "$svc_name" = "app" ]; then
                wait_health || exit 1
            fi
            BACKOFF[$svc_name]=1
        fi
    done
    sleep 1
done
