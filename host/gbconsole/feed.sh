#!/bin/sh
# feed.sh - keep gbconsole's inputs up to date from the car over ssh (H3).
#
#   feed.sh VMDIR OUTDIR [SECONDS]
#
# Writes, in OUTDIR:
#   audit.log  a copy of the car's audit log, appended to as the car writes
#              it (one sftp session; "get -a" resumes from the copy's size,
#              so the car starts no process for it)
#   status     the last line of "gbctl sentry-status --every SECONDS" (one
#              process on the car for the whole session), replaced whole
#   key.txt    "gbctl audit-key": the fingerprint to pin with gbconsole -f
#
# Then, in another terminal:
#   gbconsole -f FINGERPRINT -S OUTDIR/status OUTDIR/audit.log
#
# VMDIR holds the ssh key (id_ed25519). GB_SSH_KEY, GB_SSH_PORT (2222) and
# GB_SSH_HOST (root@127.0.0.1) override the defaults. gbctl runs as ui_t,
# which needs the test-launch policy (policy/glovebox-test-launch.secpol).
# Ctrl-C stops everything it started. The copy is what the console checks:
# the feed adds nothing to it and trusts nothing in it.
#
# SPDX-License-Identifier: Apache-2.0
set -u

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
    echo "usage: feed.sh VMDIR OUTDIR [SECONDS]" >&2
    exit 2
fi
VM=$1
OUT=$2
EVERY=${3:-2}
case $EVERY in '' | *[!0-9]*) echo "feed.sh: SECONDS is a whole number" >&2; exit 2 ;; esac

KEY=${GB_SSH_KEY:-$VM/id_ed25519}
PORT=${GB_SSH_PORT:-2222}
HOST=${GB_SSH_HOST:-root@127.0.0.1}
OPTS="-i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
OPTS="$OPTS -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2"
LOG=/data/glovebox/audit/log
UI="on -T ui_t -u 122:122"

[ -r "$KEY" ] || { echo "feed.sh: no ssh key at $KEY" >&2; exit 2; }
mkdir -p "$OUT" || exit 2

# everything started here is in this process group: stop it all together
trap 'trap - INT TERM EXIT; kill 0 2>/dev/null; exit 0' INT TERM EXIT

# shellcheck disable=SC2086
if ssh $OPTS -p "$PORT" "$HOST" "$UI gbctl audit-key" > "$OUT/key.txt" 2>> "$OUT/feed.err"; then
    FP=$(sed -n 's/.*fingerprint=\([0-9a-f]\{64\}\).*/\1/p' "$OUT/key.txt")
else
    FP=
fi
if [ -n "$FP" ]; then
    echo "feed.sh: audit key $FP"
    echo "feed.sh: run  gbconsole -f $FP -S $OUT/status $OUT/audit.log"
else
    echo "feed.sh: gbctl audit-key gave no fingerprint (see $OUT/key.txt);" \
        "gbconsole -u shows the log unpinned" >&2
fi

# the log: one sftp session, reconnected if it drops (a reboot)
(
    while :; do
        # shellcheck disable=SC2086
        while :; do
            echo "-get -a $LOG $OUT/audit.log"
            sleep 1
        done | sftp -q $OPTS -P "$PORT" -b - "$HOST" > /dev/null 2>> "$OUT/feed.err"
        sleep 2
    done
) &

# sentryd's status: one gbctl for the session; each line replaces the file
(
    while :; do
        # shellcheck disable=SC2086
        ssh $OPTS -p "$PORT" "$HOST" "$UI gbctl sentry-status --every $EVERY" 2>> "$OUT/feed.err" |
            while IFS= read -r line; do
                printf '%s\n' "$line" > "$OUT/status.tmp" && mv -f "$OUT/status.tmp" "$OUT/status"
            done
        sleep 2
    done
) &

echo "feed.sh: following; Ctrl-C stops"
wait
