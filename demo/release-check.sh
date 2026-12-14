#!/bin/sh
# release-check.sh - what the release image leaves out, checked on it.
#
#   demo/release-check.sh [-y] <release guest folder> <evidence folder>
#
# The release guest (a mkqnximage folder built as CODELAB.md Part 6 says,
# with start.sh, ssh.sh, vault.img, keystore.img and output/) is booted
# with blank Glovebox disks, checked before and after gb-provision.sh, and
# stopped at the end. Its two disks are blanked first: anything on them is
# lost. The scenarios themselves run on the test image (demo.sh): on this
# image the root shell cannot act as the UI or an app, so nothing over ssh
# can enrol or log a driver in.
#
# Exit status: 0 every check held, 1 a check failed, 2 usage or setup.
#
# SPDX-License-Identifier: Apache-2.0
set -u
[ "${1:-}" = -y ] && { GB_DEMO_AUTO=1; shift; }
[ $# = 2 ] || { echo "usage: $0 [-y] <release guest folder> <evidence folder>" >&2; exit 2; }
VM=$(cd "$1" && pwd) || exit 2
OUT=$2
# shellcheck source=demo/lib.sh
. "$(dirname "$0")/lib.sh"
[ -x "$BIN/gbverify/gbverify" ] || {
    echo "$0: $BIN/gbverify/gbverify is missing: build the host tools first (make -f host.mk tools)" >&2
    exit 2
}
demo_start "$@"
build_info "$VM"
SSH=$VM/ssh.sh
SVC='(auditd|vaultd|keyd|canaryd|sentryd)_t'

boot() { # wait for ssh after start or reboot
    i=0
    until "$SSH" true 2> /dev/null; do
        i=$((i + 1))
        [ $i -gt 60 ] && return 1
        sleep 2
    done
}

chapter "THE RELEASE IMAGE"
say "The image a car would ship with: the release keyd (no debug export), no attack"
say "apps, no remote debug agent or crash dumper, and no binary on /data or /tmp may run"
say "(noexec)."
if guest_running "$VM"; then
    echo "the guest in $VM is running: stop it first (its disks are blanked)" >&2
    echo 2 > "$OUT/.status"
    exit 2
fi
{ truncate -s 0 "$VM/vault.img" "$VM/keystore.img" &&
    truncate -s 256M "$VM/vault.img" && truncate -s 1M "$VM/keystore.img"; } ||
    { echo "cannot blank the guest's disks" >&2; echo 2 > "$OUT/.status"; exit 2; }
guest_start "$VM" || { echo "cannot start the guest in $VM" >&2; echo 2 > "$OUT/.status"; exit 2; }
"$SSH" 'mkdir -p /data/gb && cat > /data/gb/car-env.sh' < "$REPO/demo/car-env.sh" ||
    { echo "cannot copy car-env.sh to the car" >&2; echo 2 > "$OUT/.status"; exit 2; }
CAR_PRE='. /data/gb/car-env.sh; '
sleep 10

say ""
say "Blank disks: gb-mount refuses the unformatted vault partition, so only auditd runs."
car "pidin -f a_n | grep -E '$SVC'"
case "$LAST" in *auditd_t*) a=0 ;; *) a=1 ;; esac
check "before provisioning: auditd runs" $a
check_not "before provisioning: vaultd does not start (fail closed)" "vaultd_t"
check_not "before provisioning: keyd does not start" "keyd_t"

say ""
say "Provisioning, then a reboot:"
car 'gb-provision.sh --yes 2>&1 | tail -n 3'
check "provisioning finished" "$LAST_RC"
sleep 3 # shutdown alone is a one-second burst: keep it from making a 2 s streak (R11)
printf '%bcar# shutdown -S reboot%b\n' "$C_CMD" "$C_OFF"
"$SSH" 'shutdown -S reboot' > /dev/null 2>&1
sleep 10
boot
car services
n=$(printf '%s\n' "$LAST" | grep -cE "$SVC")
[ "$n" -ge 5 ]
check "after provisioning: all five services run under their own types" $?
car 'mount | grep /data/vault; tail -n 1 /data/glovebox/log/boot/gbmaint.log'
check_has "the vault is mounted (gb-mount mounts it only with encryption on)" "/data/vault"

say ""
say "Priorities: procnto caps a thread without the priority ability below 20, under"
say "sentryd's threads (20-40), which hold it (policy/glovebox.secpol)."
car 'pidin -p 1 arg | tail -n 1'
check_has "procnto runs with -P 20s" "-P 20s"
# shellcheck disable=SC2016 # expands on the car
car 'on -p 30 sh -c "pidin -F \"%N %p\" -p \$\$"'
check_has "the root shell asks for priority 30 and gets 19" "19r"
car 'pidin -F "%N %p" | grep sentryd'
check_has "sentryd's reader thread runs at 40 (FIFO)" "40f"

chapter "WHAT IS NOT ON IT"
car 'pidin -f an | grep -c -e qconn -e dumper'
[ "$LAST" = 0 ]
check "no remote debug agent (qconn) and no crash dumper run" $?
car 'secpol -t test_t > /dev/null 2>&1; echo "test_t lookup exit $?"'
check_has "the policy has no test type (test_t)" "test_t lookup exit 1"
# The baseline path does not exist, so sentryd stops either way: refused -B
# here, or (if -B were taken) at the baseline. It never starts monitoring.
car 'sentryd -b /nonexistent -s /tmp/rc-sentry -f 200 -B 2 2>&1; echo "exit $?"'
check_has "sentryd refuses the test option -B (too few event buffers)" "-B is for test images only"
# shellcheck disable=SC2016 # expands on the car
car 'pidin -f a_n | awk "NR > 1 && \$1 != 1 && \$2 == \"-\""; echo "listed"'
[ "$LAST" = listed ]
check "every process but procnto has a policy type" $?
car 'ls /dev/secpolgenerate 2>&1'
check_has "no policy learning device" "No such file"
# shellcheck disable=SC2016 # expands on the car
car 'for a in navapp malapp crasher tracegrab flooder fsencrypt; do command -v $a; done; echo "search done"'
check_has "the benign app is there (the search works)" "/navapp"
check_not "none of the attack apps, nor fsencrypt" "/malapp"
for a in crasher tracegrab flooder fsencrypt; do
    has "/$a" && check "no $a" 1
done
# shellcheck disable=SC2016 # expands on the car
car 'for f in /dev/shmem/gb-keyd-export.list /data/glovebox/st-keyd/export.list; do [ -e $f ] && echo "PRESENT $f"; done; echo "looked"'
check_not "keyd writes no debug export" "PRESENT"

chapter "WHAT ROOT CANNOT DO"
car 'on -T ui_t -u 122:122 gbctl audit-key 2>&1; echo "exit $?"'
check_has "the root shell cannot take the UI's type" "Operation not permitted"
car 'gbctl audit-key 2>&1'
check_has "the policy refuses gbctl run as root: it cannot connect to a service (eperm)" "eperm"
say "A copy of a system program (ls) is put on /tmp and on /data and run from there:"
# shellcheck disable=SC2016 # expands on the car
car 'for d in /tmp /data; do cp "$(command -v ls)" $d/rc-ls && echo "copied to $d" && $d/rc-ls -d $d && echo "RAN-FROM-$d"; rm -f $d/rc-ls; done'
check_has "the copy reached /tmp" "copied to /tmp"
check_has "the copy reached /data" "copied to /data"
check_not "it does not run from /tmp" "RAN-FROM-/tmp"
check_not "it does not run from /data" "RAN-FROM-/data"

chapter "THE AUDIT LOG"
"$SSH" 'cat /data/glovebox/audit/log' > "$OUT/audit.log" 2> /dev/null
host "$BIN/gbverify/gbverify" -u "$OUT/audit.log"
printf '%s\n' "$LAST" > "$OUT/gbverify.txt"
check "the audit log verifies whole" "$LAST_RC"
"$BIN/gbverify/gbverify" -u -v "$OUT/audit.log" > "$OUT/audit-records.txt" 2>&1
grep -E ' (SECPOL_DENY|[A-Z_]*_DENIED) |ability [^"]* denied' "$OUT/audit-records.txt" | grep -E 'type="(auditd|vaultd|keyd|canaryd|sentryd|gbmaint)_t"' > "$OUT/service-denials.txt"
[ ! -s "$OUT/service-denials.txt" ]
check "no Glovebox service was refused anything" $?

guest_stop "$VM"
demo_end
