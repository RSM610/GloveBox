#!/bin/sh
# learn-host.sh - drive learn.sh's three phases on a running guest from the
# host, rebooting between them, and collect what the guest learned
# (README.md, "How it is built").
#
#   policy/learn-host.sh <guest folder> <out folder> [target test folder]
#
# <guest folder> holds ssh.sh (ssh as root to the guest) and start.sh
# (starts its QEMU, pid in output/qemu.pid: stage 1 power-cycles it). The optional
# test folder holds the target unit tests (test_codec ... test_export),
# run as test_t by learn-tests.sh after the last phase. Everything the run
# prints goes to <out folder>/learn-*.txt; after each phase the guest's
# /dev/secpolgenerate/policy and errors are copied to <out folder>
# (before each reboot secpolgenerate is stopped with SIGTERM, which is when
# it saves its state, so the last copy holds everything; the earlier ones
# show what each phase added). On a secure
# image those files do not exist and the run is the regression.
#
# SPDX-License-Identifier: Apache-2.0
set -u
{ [ $# -ge 2 ] && [ $# -le 3 ]; } || { echo "usage: $0 <guest folder> <out folder> [test folder]" >&2; exit 2; }
VM=$1 OUT=$2 TESTS=${3:-}
HERE=$(cd "$(dirname "$0")" && pwd)
SSH=$VM/ssh.sh
[ -x "$SSH" ] || { echo "$0: $SSH not found" >&2; exit 1; }
mkdir -p "$OUT"

put() { # local file, remote path, mode
    "$SSH" "cat > '$2' && chmod $3 '$2'" < "$1" || { echo "$0: copy of $1 failed" >&2; exit 1; }
}
wait_up() {
    i=0
    while [ $i -lt 60 ]; do
        "$SSH" true 2>/dev/null && return 0
        i=$((i + 1)); sleep 2
    done
    echo "$0: the guest did not come back" >&2; exit 1
}
reboot_guest() {
    # secpolgenerate writes its state file (-s) only on SIGTERM, and
    # shutdown does not give it that chance (results11 lost each boot's
    # rules). On a stage 1 image, stop it, wait for the save, sync, and
    # power the guest off and on from the host: with secpolgenerate gone,
    # shutdown hangs on the open image (results12).
    # shellcheck disable=SC2016 # expands on the guest
    gen=$("$SSH" 'S=/data/var/secpol/saved-state
        pidin ar 2>/dev/null | grep -q "[s]ecpolgenerate" || { echo none; exit 0; }
        before=$(wc -c < $S 2>/dev/null)
        slay -s TERM secpolgenerate >/dev/null 2>&1
        i=0
        while pidin ar 2>/dev/null | grep -q "[s]ecpolgenerate"; do
            i=$((i + 1)); [ $i -gt 30 ] && { echo "secpolgenerate did not exit"; exit 1; }
            sleep 1
        done
        sync; sleep 2; sync
        echo "secpolgenerate saved its state: $S $before -> $(wc -c < $S) bytes"') ||
        { echo "$0: secpolgenerate's state was not saved; stopping" >&2; exit 1; }
    boot0=$("$SSH" 'pidin info | sed -n 1p' 2>/dev/null)
    if [ "$gen" = none ]; then
        "$SSH" 'shutdown -S reboot' >/dev/null 2>&1
        sleep 10   # let it go down before probing again
    else
        echo "   $gen; power-cycling the guest"
        pid=$(cat "$VM/output/qemu.pid" 2>/dev/null)
        [ -n "$pid" ] && kill "$pid" 2>/dev/null
        i=0
        while [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; do
            i=$((i + 1)); [ $i -gt 30 ] && { echo "$0: QEMU did not stop" >&2; exit 1; }
            sleep 1
        done
        "$VM/start.sh" >/dev/null 2>&1 || { echo "$0: $VM/start.sh failed" >&2; exit 1; }
    fi
    wait_up
    # a refused shutdown leaves the guest up and the next phase on the same
    # boot (results11: the secure policy refused it at first)
    [ "$("$SSH" 'pidin info | sed -n 1p' 2>/dev/null)" != "$boot0" ] ||
        { echo "$0: the guest did not reboot; stopping" >&2; exit 1; }
    sleep 15   # SLM: gbmaint, gb-mount, the five services
}
fetch() { # label
    "$SSH" 'cat /dev/secpolgenerate/policy' > "$OUT/policy-$1.secpol" 2>/dev/null ||
        rm -f "$OUT/policy-$1.secpol"
    "$SSH" 'cat /dev/secpolgenerate/errors' > "$OUT/errors-$1.txt" 2>/dev/null ||
        rm -f "$OUT/errors-$1.txt"
}
phase() { # name
    echo "== learn.sh $1"
    "$SSH" "sh /data/gb/learn.sh $1" > "$OUT/learn-$1.txt" 2>&1
    echo "   exit $? (output in $OUT/learn-$1.txt)"
    fetch "$1"
}

wait_up
"$SSH" 'mkdir -p /data/gb/tests' || exit 1
put "$HERE/learn.sh" /data/gb/learn.sh 755
put "$HERE/learn-tests.sh" /data/gb/tests/learn-tests.sh 755
if [ -n "$TESTS" ]; then
    for t in "$TESTS"/test_*; do
        [ -f "$t" ] && put "$t" "/data/gb/tests/${t##*/}" 755
    done
fi

phase provision
reboot_guest
phase run
reboot_guest
phase after
if [ -n "$TESTS" ]; then
    echo "== learn-tests.sh"
    "$SSH" 'sh /data/gb/tests/learn-tests.sh' > "$OUT/learn-tests.txt" 2>&1
    echo "   exit $? (output in $OUT/learn-tests.txt)"
    fetch tests
fi
"$SSH" 'cat /data/glovebox/audit/log' > "$OUT/audit.log" 2>/dev/null
"$SSH" 'cat /data/glovebox/st-keyd/export.list 2>/dev/null' > "$OUT/keyd-export.list"
"$SSH" 'pidin -f a_n' > "$OUT/pidin-types.txt" 2>&1
echo "== done: $OUT"
