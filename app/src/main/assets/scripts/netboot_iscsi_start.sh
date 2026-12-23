#!/system/bin/sh

# Start the iSCSI target alone (no PXE): the ISOs are shared as read-only
# CD drives on port 3260, like the SMB sharing but block level.
# Usage: netboot_iscsi_start.sh <job-file>
#
# The job file holds shell-quoted assignments: NATIVE_DIR, WWW_SRC, IP.
# It is sourced and deleted at once. Last stdout line is the status.

if [ -z "$ISODROID_NS" ] && [ -r /proc/1/ns/mnt ] && command -v nsenter >/dev/null 2>&1 \
    && nsenter --mount=/proc/1/ns/mnt -- true 2>/dev/null; then
    export ISODROID_NS=1
    exec nsenter --mount=/proc/1/ns/mnt -- "$0" "$@"
fi

JOB="$1"
if [ -z "$JOB" ] || [ ! -f "$JOB" ]; then
    echo "Error: iscsi job file missing"
    exit 1
fi
. "$JOB"
rm -f "$JOB"

BASE=/data/local/tmp/isodroid-iscsi
WWW="$BASE/www"
LOG="$BASE/iscsi.log"
PIDFILE="$BASE/iscsi.pid"
CONF="$BASE/server.conf"

if [ -x "$NATIVE_DIR/libisodroid_netboot.so" ]; then
    SERVER="$NATIVE_DIR/libisodroid_netboot.so"
else
    echo "Error: netboot server binary not found (bundle libisodroid_netboot.so in the app)"
    exit 1
fi

# Stop a previous standalone instance. The PXE instance is separate and
# is stopped by the app before this script runs, so port 3260 is free.
if [ -f "$PIDFILE" ]; then
    PID=$(cat "$PIDFILE" 2>/dev/null)
    if [ -n "$PID" ] && [ -d "/proc/$PID" ]; then
        kill "$PID" 2>/dev/null
        sleep 1
        [ -d "/proc/$PID" ] && kill -9 "$PID" 2>/dev/null
    fi
    rm -f "$PIDFILE"
fi

mkdir -p "$WWW" 2>/dev/null || {
    echo "Error: cannot create $WWW"
    exit 1
}
rm -f "$WWW"/* 2>/dev/null

# ISO links and iscsi.map come from the app. A linked file stays a link:
# an image of several gigabytes must not be copied a second time.
if [ -n "$WWW_SRC" ] && [ -d "$WWW_SRC" ]; then
    for f in "$WWW_SRC"/*; do
        [ -e "$f" ] || continue
        base=$(basename "$f")
        if [ -L "$f" ]; then
            ln -sf "$f" "$WWW/$base" 2>/dev/null || cp -f "$f" "$WWW/$base"
        else
            cp -f "$f" "$WWW/$base"
        fi
    done
fi

sq() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\"'\"'/g")"; }

umask 077
{
    echo "MODE='iscsi'"
    echo "IP=$(sq "${IP:-}")"
    echo "ISCSI_PORT='3260'"
    echo "WWW_DIR=$(sq "$WWW")"
} > "$CONF"

: > "$LOG"
"$SERVER" "$CONF" </dev/null >>"$LOG" 2>&1 &
PID=$!
echo "$PID" > "$PIDFILE"

listening() {
    HEX=$(printf '%04X' "$1" 2>/dev/null)
    [ -n "$HEX" ] || return 1
    grep -qi ":${HEX} " /proc/net/tcp /proc/net/tcp6 2>/dev/null
}

i=0
while [ "$i" -lt 25 ]; do
    if [ ! -d "/proc/$PID" ]; then
        break
    fi
    if listening 3260; then
        echo "Success"
        exit 0
    fi
    sleep 0.2 2>/dev/null || sleep 1
    i=$((i + 1))
done

if [ -d "/proc/$PID" ]; then
    echo "Success"
    exit 0
fi

ERR=$(tail -n 1 "$LOG" 2>/dev/null | tr -d '\r')
[ -n "$ERR" ] || ERR="iscsi server did not start"
echo "Error: $ERR"
exit 1
