#!/bin/sh
# learn.sh - stage 1 (P1, tab 5): on the open-mode image, start every
# Glovebox service under its type and run every scenario step, so that
# secpolgenerate records what each type needs. Then review the result
# against tab 5 (README.md, "Review") before it goes into the secure image.
#
# Run as root on the target from the folder that holds bin/ (the five
# servers, gbctl and the apps) and sentry_baseline.conf. Disks: the vault
# partition is $VAULT_DEV (QNX6, formatted here) and the keystore is the
# raw partition $KS_DEV (zeroed here). Everything on both is lost.
#
# The attack apps (malapp, crasher, tracegrab, flooder) run too: their
# own start-up needs are real, but in open mode nothing refuses them, so
# secpolgenerate also records what they attempted. The review removes those
# grants. They run last, after the handover, so a Sentry response to them
# cannot stop the benign steps.
#
# SPDX-License-Identifier: Apache-2.0
set -u
G=$(cd "$(dirname "$0")" && pwd)
VAULT_DEV=${VAULT_DEV:-/dev/hd1}
KS_DEV=${KS_DEV:-/dev/hd2}
MNT=$G/../vault
PIN=123456
FOB=fob-learn
SHARE1=1111111111111111111111111111111111111111111111111111111111111111
SHARE2=2222222222222222222222222222222222222222222222222222222222222222
SHARE3=3333333333333333333333333333333333333333333333333333333333333333
cd "$G" || exit 1

step() { echo; echo "== $*"; }
stop_all() {
    slay -f keyd vaultd canaryd sentryd auditd >/dev/null 2>&1
    sleep 2
}
start_all() {
    on -T auditd_t  bin/auditd -l "$G/audit/log" -k "$G/audit/key" -a "$G/audit/anchor" -s "$G/st-audit" >> auditd.out 2>&1 &
    sleep 2
    # canaryd before sentryd: sentryd raises R13 (and an L4 lockdown) if no
    # canary event comes within 2P + grace (1.3 s) of libsecpolev starting.
    # canaryd's sends fail harmlessly until /dev/sentry/canary exists.
    on -T canaryd_t bin/canaryd >> canaryd.out 2>&1 &
    on -T sentryd_t bin/sentryd -b "$G/sentry_baseline.conf" -s "$G/st-sentry" -f 200 >> sentryd.out 2>&1 &
    sleep 3
    on -T vaultd_t  bin/vaultd -r "$MNT/v" -m "$MNT" -s "$G/st-vault" -i "$G/identity" >> vaultd.out 2>&1 &
    sleep 2
    on -T keyd_t    bin/keyd -k "$KS_DEV" -i "$G/identity" -s "$G/st-keyd" >> keyd.out 2>&1 &
    # sentryd needs 10 good periods (5 s) before vaultd takes a login
    sleep 8
    pidin -f a_n | grep -E "auditd_t|sentryd_t|canaryd_t|vaultd_t|keyd_t"
}
gbctl() { on -T ui_t bin/gbctl "$@"; echo "exit $?"; }
# After a start, keyd answers EBUSY until vaultd has locked every vault, and
# vaultd takes logins only once sentryd is HEALTHY: try for up to 60 s.
try_login() { # driver share
    i=0
    while [ $i -lt 30 ]; do
        out=$(printf '%s\n%s\n%s\n' $PIN $FOB "$2" | on -T ui_t bin/gbctl login "$1" phone)
        case "$out" in *result=ok*) echo "$out (try $((i + 1)))"; return 0 ;; esac
        i=$((i + 1)); sleep 2
    done
    echo "$out (gave up)"; return 1
}

step "fresh disks and state"
stop_all
umount "$MNT" 2>/dev/null
rm -rf audit st-audit st-keyd st-vault st-sentry ./*.out
dd if=/dev/zero of="$KS_DEV" bs=4k count=256 2>/dev/null
mkqnx6fs -q "$VAULT_DEV" || exit 1
mkdir -p "$MNT" && mount -t qnx6 -o crypto=enable "$VAULT_DEV" "$MNT" || exit 1
mkdir -p "$MNT/v" && chmod 700 "$MNT/v"
printf '0123456789abcdef0123456789abcdef\n1\n' > identity
for d in audit st-audit st-keyd st-vault st-sentry; do mkdir -p "$d" && chmod 700 "$d"; done

step "first start: auditd makes its key and log, keyd a blank keystore"
start_all

step "S1: enrol two drivers, log in, each app writes and reads its classes"
printf '%s\n%s\n%s\n' $PIN $FOB $SHARE1 | gbctl enrol --recovery-to-stdout | tee enrol1.txt
try_login 1 $SHARE1
on -T navapp_t bin/navapp put NAVA 3; on -T navapp_t bin/navapp list; on -T navapp_t bin/navapp get NAVA-0001
for c in contacts devices; do
    on -T phonesync_t bin/phonesync put $c PHA 2; on -T phonesync_t bin/phonesync list $c
    on -T phonesync_t bin/phonesync get $c PHA-0001
done
# a second enrolment and a phone change need a driver's session
printf '%s\n%s\n%s\n' $PIN $FOB $SHARE2 | gbctl enrol --recovery-to-stdout | tee enrol2.txt
gbctl list

step "S2: the other driver; phone lost: recovery-code login, new phone, ignition off"
gbctl logout 1
try_login 2 $SHARE2
on -T navapp_t bin/navapp put NAVB 2; on -T navapp_t bin/navapp list
on -T phonesync_t bin/phonesync put contacts PHB 2
gbctl logout 2
RC=$(sed -n 's/^RECOVERY \([0-9A-Z]*\).*/\1/p' enrol1.txt)
printf '%s\n%s\n%s\n' $PIN $FOB "$RC" | gbctl login 1 recovery
on -T navapp_t bin/navapp list
# only a recovery-code session may replace the phone; it ends the session
printf '%s\n' $SHARE3 | gbctl replace-phone      # driver 1's share is SHARE3 from here
try_login 1 $SHARE3
gbctl ignition-off

step "restart: every service starts again on existing state"
stop_all
start_all
try_login 1 $SHARE3
on -T navapp_t bin/navapp get NAVA-0002

step "remove a driver, then hand the car over (erases every vault)"
printf '%s\n%s\n%s\n' $PIN $FOB $SHARE3 | gbctl remove-driver 2 --yes
printf '%s\n%s\n%s\n' $PIN $FOB $SHARE3 | gbctl handover --yes
gbctl list

step "S3 to S6: the attack apps (their attempts are removed in the review)"
printf '%s\n%s\n%s\n' $PIN $FOB $SHARE1 | gbctl enrol --recovery-to-stdout | grep -v RECOVERY
try_login 1 $SHARE1
printf '#!/bin/sh\necho dropped\n' > /tmp/dropped && chmod 755 /tmp/dropped
on -T untrusted_app_t bin/malapp all --raw "$KS_DEV" --exec /tmp/dropped; echo "malapp exit $?"
on -T untrusted_app_t bin/crasher CRASHMARK 64 1 segv; echo "crasher exit $?"
on -T untrusted_app_t bin/tracegrab start 2; echo "tracegrab exit $?"
on -T untrusted_app_t bin/flooder 50 2; echo "flooder exit $?"
rm -f /tmp/dropped

step "stop"
sleep 2
stop_all
for f in auditd sentryd canaryd vaultd keyd; do echo "-- $f.out"; cat $f.out; done
echo
echo "== done. Now copy /dev/secpolgenerate/policy off the target (README.md)."
