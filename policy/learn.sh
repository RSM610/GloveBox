#!/bin/sh
# shellcheck disable=SC2086 # NAV, PHONE, UI and BAD are option lists ("-T <type> -u <uid>:<gid>") split on purpose
# learn.sh - stage 1 (P1, tab 5): on the open-mode image, drive the stack
# SLM started (image/README.md) through every scenario step, so that
# secpolgenerate records what each type needs, as each runs for real: under
# SLM, as its own non-root user. Then review the result against tab 5
# (README.md, "Review") before it goes into the secure image. On a secure
# image the same run is the regression (every benign step works, every
# attack is refused).
#
# Three phases, with a reboot after the first two (learn-host.sh drives
# them from the host; secpolgenerate keeps what it learned across a reboot
# in /data/var/secpol/saved-state):
#
#   learn.sh provision    new disks, identity and state (gb-provision.sh)
#     -- reboot: SLM starts gbmaint (nothing pending), gb-mount, the services
#   learn.sh run          S1, S2, SLM restarts, remove a driver, handover
#     -- reboot: gbmaint finishes the erase at block level; auditd logs it
#   learn.sh after        keyd serves a blank keystore again; a new driver;
#                         the attack apps; a forced-drop sentryd (-B)
#
# Run as root on the target. The Glovebox binaries are in the boot image
# (/proc/boot, on PATH). Apps run under their types and their own users
# (image/snippets/uids.custom).
#
# The attack apps (malapp, crasher, tracegrab, flooder) run last: their own
# start-up needs are real, but in open mode nothing refuses them, so
# secpolgenerate also records what they attempted. The review removes those
# grants.
#
# SPDX-License-Identifier: Apache-2.0
set -u
KS_DEV=/dev/hd2
GB=/data/glovebox
PIN=123456
FOB=fob-learn
SHARE1=1111111111111111111111111111111111111111111111111111111111111111
SHARE2=2222222222222222222222222222222222222222222222222222222222222222
SHARE3=3333333333333333333333333333333333333333333333333333333333333333
SHARE4=4444444444444444444444444444444444444444444444444444444444444444
NAV="-T navapp_t -u 120:120"
PHONE="-T phonesync_t -u 121:121"
UI="-T ui_t -u 122:122"
BAD="-T untrusted_app_t -u 123:123"
OUT=${LEARN_OUT:-/data/gb/learn-out}
mkdir -p "$OUT"

step() { echo; echo "== $*"; }
gbctl() { on $UI gbctl "$@"; echo "exit $?"; }
services() { pidin -f a_n | grep -E "auditd_t|sentryd_t|canaryd_t|vaultd_t|keyd_t|gbmaint_t"; }
# The pid of a running program, by the name of its executable, or nothing.
pid_of() {
    for d in /proc/[0-9]*; do
        exe=$(cat "$d/exefile" 2>/dev/null) || continue
        [ "${exe##*/}" = "$1" ] && { echo "${d#/proc/}"; return 0; }
    done
    return 0
}
# Wait (up to 60 s) for all five services, as SLM starts them.
wait_services() {
    i=0
    while [ $i -lt 30 ]; do
        n=0
        for s in auditd vaultd keyd canaryd sentryd; do [ -n "$(pid_of $s)" ] && n=$((n + 1)); done
        [ $n = 5 ] && { services; return 0; }
        i=$((i + 1)); sleep 2
    done
    echo "services did not all start:"; services; return 1
}
# After a start keyd answers EBUSY until vaultd has locked every vault, and
# vaultd takes logins only once sentryd is HEALTHY: try for up to 60 s.
try_login() { # driver share
    i=0
    while [ $i -lt 30 ]; do
        out=$(printf '%s\n%s\n%s\n' "$PIN" "$FOB" "$2" | on $UI gbctl login "$1" phone)
        case "$out" in *result=ok*) echo "$out (try $((i + 1)))"; return 0 ;; esac
        i=$((i + 1)); sleep 2
    done
    echo "$out (gave up)"; return 1
}
# SIGKILL is an abnormal end, so SLM restarts the service (a SIGTERM exit
# is normal and is not restarted). Waits up to 30 s for the new process.
kill_and_wait() { # name
    old=$(pid_of "$1")
    [ -n "$old" ] || { echo "$1 is not running"; return 1; }
    kill -9 "$old"
    i=0
    while [ $i -lt 15 ]; do
        sleep 2
        new=$(pid_of "$1")
        [ -n "$new" ] && [ "$new" != "$old" ] && { echo "$1 restarted by SLM: pid $old -> $new"; return 0; }
        i=$((i + 1))
    done
    echo "$1 was not restarted"; return 1
}
logs() {
    for f in boot/gbmaint boot/gb-mount auditd/auditd vaultd/vaultd keyd/keyd canaryd/canaryd sentryd/sentryd; do
        echo "-- $GB/log/$f.log"; tail -n 20 "$GB/log/$f.log" 2>/dev/null
    done
}

phase_provision() {
    step "provision: new disks, identity and state"
    gb-provision.sh --yes || exit 1
    echo "now reboot"
}

phase_run() {
    step "boot: SLM started every service under its type and user"
    wait_services || exit 1
    ls -ln /dev/hd2 /data/vault /data/glovebox
    cat "$GB/log/boot/gbmaint.log" "$GB/log/boot/gb-mount.log" 2>/dev/null

    step "S1: enrol two drivers, log in, each app writes and reads its classes"
    printf '%s\n%s\n%s\n' $PIN $FOB $SHARE1 | gbctl enrol --recovery-to-stdout | tee "$OUT/enrol1.txt"
    try_login 1 $SHARE1
    on $NAV navapp put NAVA 3; on $NAV navapp list; on $NAV navapp get NAVA-0001
    for c in contacts devices; do
        on $PHONE phonesync put "$c" PHA 2; on $PHONE phonesync list "$c"
        on $PHONE phonesync get "$c" PHA-0001
    done
    printf '%s\n%s\n%s\n' $PIN $FOB $SHARE2 | gbctl enrol --recovery-to-stdout | tee "$OUT/enrol2.txt"
    gbctl list
    gbctl audit-key   # the fingerprint for a pinned gbverify -f

    step "S2: the other driver; phone lost: recovery-code login, new phone, ignition off"
    gbctl logout 1
    try_login 2 $SHARE2
    on $NAV navapp put NAVB 2; on $NAV navapp list
    on $PHONE phonesync put contacts PHB 2
    gbctl logout 2
    RC=$(sed -n 's/^RECOVERY \([0-9A-Z]*\).*/\1/p' "$OUT/enrol1.txt")
    printf '%s\n%s\n%s\n' $PIN $FOB "$RC" | gbctl login 1 recovery
    on $NAV navapp list
    printf '%s\n' $SHARE3 | gbctl replace-phone      # driver 1's share is SHARE3 from here
    try_login 1 $SHARE3
    gbctl ignition-off

    step "SLM restarts: each service killed once comes back, the state is kept"
    for s in auditd sentryd canaryd vaultd keyd; do kill_and_wait $s; done
    wait_services
    try_login 1 $SHARE3
    on $NAV navapp get NAVA-0002

    step "remove a driver, then hand the car over (erases every vault)"
    printf '%s\n%s\n%s\n' $PIN $FOB $SHARE3 | gbctl remove-driver 2 --yes
    printf '%s\n%s\n%s\n' $PIN $FOB $SHARE3 | gbctl handover --yes
    gbctl list   # refused from here until the boot-time erase
    logs
    echo "now reboot: gbmaint finishes the erase"
}

phase_after() {
    step "after the reboot: gbmaint's erase, then a blank keystore"
    cat "$GB/log/boot/gbmaint.log" 2>/dev/null
    cat "$GB/gbmaint/erase.note" 2>/dev/null
    cat "$GB/identity"
    wait_services || exit 1
    gbctl list
    printf '%s\n%s\n%s\n' $PIN $FOB $SHARE4 | gbctl enrol --recovery-to-stdout | grep -v RECOVERY
    try_login 1 $SHARE4
    on $NAV navapp put NAVC 1; on $NAV navapp list

    step "S3 to S5: the attack apps (their attempts are removed in the review)"
    printf '#!/bin/sh\necho dropped\n' > /tmp/dropped && chmod 755 /tmp/dropped
    on $BAD malapp all --raw "$KS_DEV" --exec /tmp/dropped; echo "malapp exit $?"
    on $BAD crasher CRASHMARK 64 1 segv; echo "crasher exit $?"
    on $BAD tracegrab start 2; echo "tracegrab exit $?"
    rm -f /tmp/dropped

    step "S6: flooder against a sentryd with 2 libsecpolev buffers (-B 2)"
    slmctl "stop gb-sentryd"
    sleep 1
    on -T sentryd_t -u 114:114 sentryd -b /proc/boot/sentry_baseline.conf \
        -s "$GB/st-sentry" -f 200 -B 2 >> "$GB/log/sentryd/sentryd-B2.log" 2>&1 &
    sleep 8
    on $BAD flooder 50 2; echo "flooder exit $?"
    sleep 2
    slay -f sentryd >/dev/null 2>&1
    sleep 1
    slmctl "start gb-sentryd"
    tail -n 20 "$GB/log/sentryd/sentryd-B2.log"

    step "done"
    sleep 2
    services
    logs
    echo
    echo "== now copy /dev/secpolgenerate/policy and errors off the target (README.md)."
}

case ${1:-} in
provision) phase_provision ;;
run) phase_run ;;
after) phase_after ;;
*) echo "usage: $0 provision|run|after" >&2; exit 2 ;;
esac
