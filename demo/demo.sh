#!/bin/sh
# demo.sh - Glovebox, end to end, on the QEMU guest: the story a judge
# watches, with every claim checked and the evidence saved.
#
#   demo/demo.sh [-y] [--no-baseline] <glovebox guest> <open guest> <evidence folder>
#
#   <glovebox guest>  the folder with the secure test image (vm-test/ in
#                     CODELAB.md): start.sh, ssh.sh, vault.img, keystore.img,
#                     output/
#   <open guest>      the folder baseline.sh uses (vm-plain/); with
#                     --no-baseline it is not used (give any folder)
#   -y                no pauses (an unattended evidence run)
#
# Chapters: the baseline head unit (baseline.sh); a freshly provisioned car;
# S1 two drivers, separate vaults; S2 a lost phone and a forensic copy of
# the parked car's disks; S3 a malicious app; S4 a crash holding driver
# data; S5 a trace grab; S6 the monitor stopped, then losing events, and a
# flooding app killed; the monitor's canary killed; the handover erase and
# a copy of the disks after it; S7 a compromised service and a downloaded
# app both refused when they try to forge the audit log; S8 the signed audit
# log checked, then tampered with.
#
# The car is provisioned again at the start: its disks, identity, keys and
# audit log are new. gbconsole can watch from another terminal; the command
# is printed once the feed is up. The guest is left running at the end.
# Evidence: <evidence folder>/ (checks.txt, transcript.txt, gbcarve-*.txt,
# gbverify-*.txt, frames/, audit.log).
#
# SPDX-License-Identifier: Apache-2.0
set -u
BASELINE=1
while [ $# -gt 0 ]; do
    case $1 in
    -y) GB_DEMO_AUTO=1; shift ;;
    --no-baseline) BASELINE=0; shift ;;
    *) break ;;
    esac
done
[ $# = 3 ] || {
    echo "usage: $0 [-y] [--no-baseline] <glovebox guest> <open guest> <evidence folder>" >&2
    exit 2
}
VM=$(cd "$1" && pwd) || exit 2
OPEN=$2
OUT=$3
[ "${GB_DEMO_AUTO:-0}" = 1 ] && Y=-y || Y=
[ "$BASELINE" = 0 ] && NB=--no-baseline || NB=
# shellcheck source=demo/lib.sh
. "$(dirname "$0")/lib.sh"
for t in gbcarve gbverify gbconsole; do
    [ -x "$BIN/$t/$t" ] || {
        echo "$0: $BIN/$t/$t is missing: build the host tools first (make -f host.mk tools)" >&2
        exit 2
    }
done
# shellcheck disable=SC2086
demo_start $Y $NB "$VM" "$OPEN" "$OUT"
build_info "$VM"
SSH=$VM/ssh.sh
CARVE=$BIN/gbcarve/gbcarve
SYSDISK=$VM/output/disk-qemu # the car's system disk (/data: audit log, keyd's state)
mkdir -p "$OUT/frames"

# The drivers' secrets (the PIN, the car's key fob, the phone's share).
PIN_A=123456 PIN_B=246810 PIN_N=135790 FOB=fob-1
SHARE_A=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
SHARE_A2=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
SHARE_B=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
SHARE_N=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd

# The live feed for gbconsole (feed.sh, in its own process group: it stops
# with "kill 0"). It is paused across reboots: its reconnects on top of the
# boot's own ssh traffic would trip the flood rule.
FEED_PID=
start_feed() {
    setsid "$REPO/host/gbconsole/feed.sh" "$VM" "$OUT/feed" 2 >> "$OUT/feed.out" 2>&1 &
    FEED_PID=$!
}
stop_feed() {
    [ -n "$FEED_PID" ] || return 0
    kill "$FEED_PID" 2> /dev/null
    wait "$FEED_PID" 2> /dev/null
    FEED_PID=
}
trap stop_feed EXIT
trap 'stop_feed; exit 1' INT TERM

# gbconsole's view right now, as plain text, for the evidence (-l: the feed
# is a live copy, so a record still being copied at its end is left out).
frame() { # name
    [ -s "$OUT/feed/audit.log" ] || return 0
    "$BIN/gbconsole/gbconsole" -f "$FP" -S "$OUT/feed/status" -1 -l -g 40x150 \
        "$OUT/feed/audit.log" > "$OUT/frames/$1.txt" 2>&1
}

# Search an image for a list's patterns; the report is kept.
carve() { # report-name image list
    host "$CARVE" -l "$3" -n 3 "$2"
    printf '%s\n' "$LAST" > "$OUT/gbcarve-$1.txt"
}

# A copy of the car's two Glovebox disks, as someone with the hardware
# would take one. The system disk is searched in place.
snapshot() { # folder
    "$SSH" sync > /dev/null 2>&1
    sleep 1
    mkdir -p "$OUT/$1"
    cp "$VM/vault.img" "$OUT/$1/vault.img" && cp "$VM/keystore.img" "$OUT/$1/keystore.img"
    (cd "$OUT/$1" && sha256sum vault.img keystore.img > sha256.txt)
}

# keyd's debug export (test build only): the device secret and each wrapped
# key, as a gbcarve list. An all-zero entry is an empty slot, not a secret
# (it would match any zeroed disk), so it is left out.
# keyd's debug list (test build) is in RAM on the car, so it never reaches a
# disk the demo carves, and starts again at each boot: what it held is
# merged into the host's copy, which only grows, as the list itself does.
keyd_secrets() {
    { cat "$OUT/keyd-secrets.lst" 2> /dev/null
        "$SSH" 'cat /dev/shmem/gb-keyd-export.list' 2> /dev/null |
            grep '^hex:' | grep -v '^hex:\(00\)*$'; } |
        awk '!seen[$0]++' > "$OUT/keyd-secrets.tmp" && mv "$OUT/keyd-secrets.tmp" "$OUT/keyd-secrets.lst"
}

# The same secrets as hex text, each written as the bytes of that text (so
# gbcarve names a match by its line and never prints it): a copy of the
# list on a disk would show up here, where a search for the raw bytes
# misses it.
keyd_secrets_as_text() {
    sed -n 's/^hex://p' "$OUT/keyd-secrets.lst" | while read -r h; do
        printf 'hex:%s\n' "$(printf '%s' "$h" | od -An -tx1 | tr -d ' \n')"
    done > "$OUT/keyd-secrets-text.lst"
}

reboot_car() {
    feed=$FEED_PID
    stop_feed
    boot0=$("$SSH" 'pidin info | sed -n 1p' 2>/dev/null)
    sleep 3 # shutdown alone is a one-second burst: keep it from making a 2 s streak (R11)
    printf '%bcar# shutdown -S reboot%b\n' "$C_CMD" "$C_OFF"
    "$SSH" 'shutdown -S reboot' > /dev/null 2>&1
    sleep 10
    i=0
    until "$SSH" true 2> /dev/null; do
        i=$((i + 1))
        [ $i -gt 60 ] && break
        sleep 2
    done
    [ "$("$SSH" 'pidin info | sed -n 1p' 2>/dev/null)" != "$boot0" ]
    check "the car rebooted" $?
    car services
    check "SLM started all five Glovebox services" "$LAST_RC"
    sleep 5
    [ -n "$feed" ] && start_feed
    return 0
}

# ---------------------------------------------------------------- baseline
if [ "$BASELINE" = 1 ]; then
    guest_stop "$VM" # both guests use the same ssh port
    # shellcheck disable=SC2086
    GB_DEMO_INNER='' GB_DEMO_COLOR=$GB_DEMO_COLOR "$REPO/demo/baseline.sh" $Y "$OPEN" "$OUT/baseline"
    check "baseline: the plain head unit leaks both drivers' data after a factory reset" $?
    pause
fi

# ------------------------------------------------------------------- setup
chapter "A NEW CAR WITH GLOVEBOX"
say "Every PIN, fob value, phone share and recovery code in this run is a throwaway"
say "demo value, printed so the run can be followed and repeated."
say "The same QNX 8 head unit, now with Glovebox: five services, each under its own"
say "security type and user, started by SLM under a secure security policy."
guest_start "$VM" || { echo "cannot start the guest in $VM" >&2; echo 2 > "$OUT/.status"; exit 2; }
"$SSH" 'mkdir -p /data/gb && cat > /data/gb/car-env.sh' < "$REPO/demo/car-env.sh" ||
    { echo "cannot copy car-env.sh to the car" >&2; echo 2 > "$OUT/.status"; exit 2; }
CAR_PRE='. /data/gb/car-env.sh; '
car 'ls /dev/secpolgenerate 2>&1; secpolgenerate -h > /dev/null 2>&1; echo "policy learning tool: $?"'
check_has "the image enforces its policy (no policy learning on this image)" "No such file"
say "Provisioning: new disks, a new device identity, new keys, a new audit log."
car 'gb-provision.sh --yes 2>&1 | tail -n 3'
check "provisioning finished" "$LAST_RC"
reboot_car
car 'pidin -f a_n | grep -E "(auditd|vaultd|keyd|canaryd|sentryd)_t"; ls -ln /dev/hd2 /data/vault'
n=0
for t in auditd_t vaultd_t keyd_t canaryd_t sentryd_t; do has " $t " && n=$((n + 1)); done
[ $n = 5 ]
check "the five services run, each under its own secpol type" $?
printf '%s\n' "$LAST" | grep -Eq '^brw------- +[0-9]+ +112 +112 .*/dev/hd2'
check "the keystore disk is keyd's alone (uid 112, mode 0600)" $?
printf '%s\n' "$LAST" | grep -Eq '^drwx------ +[0-9]+ +111 +111 .* v *$'
check "the vault folder is vaultd's alone (uid 111, mode 0700)" $?
say "The host starts the live audit feed: it copies the car's log as it grows."

rm -rf "$OUT/feed" "$OUT/feed.out"
start_feed
i=0
until [ -s "$OUT/feed/key.txt" ] && [ -s "$OUT/feed/audit.log" ]; do
    i=$((i + 1))
    [ $i -gt 30 ] && break
    sleep 1
done
FP=$(sed -n 's/.*fingerprint=\([0-9a-f]\{64\}\).*/\1/p' "$OUT/feed/key.txt" 2>/dev/null)
[ -n "$FP" ]
check "the live feed has the audit key's fingerprint" $?
car 'ui gbctl audit-key'
check_has "the car reports the same audit key fingerprint (gbctl audit-key)" "${FP:-none}"
cat > "$OUT/console.sh" << EOF
#!/bin/sh
exec "$BIN/gbconsole/gbconsole" -f $FP -S "$OUT/feed/status" "$OUT/feed/audit.log"
EOF
chmod +x "$OUT/console.sh"
say ""
say "Watch it live: in another terminal (at least 120x35), run"
say "    $OUT/console.sh"
frame 00-new-car
pause

# ---------------------------------------------------------------------- S1
chapter "S1: TWO DRIVERS, TWO VAULTS"
say "Driver A enrols (the owner): PIN, the car's key fob and a share from their phone."
car "secrets $PIN_A $FOB $SHARE_A | ui gbctl enrol --recovery-to-stdout"
check_has "driver A enrolled as the owner" "ENROL result=ok driver=1 owner=1"
RC_A=$(printf '%s\n' "$LAST" | sed -n 's/^RECOVERY \([0-9A-Z]*\).*/\1/p')
car "signin 1 $PIN_A $FOB $SHARE_A"
check_has "driver A logged in" "result=ok"
say "Driver A drives: the navigation app saves history, the phone app syncs contacts."
car 'nav navapp put GBDEMO-NAV-A 3 | tail -n 1; phone phonesync put contacts GBDEMO-PH-A 2 | tail -n 1'
check_has "driver A's navigation history stored in A's vault" "class=nav stored=3"
check_has "driver A's contacts stored in A's vault" "class=contacts stored=2"
say "Driver B enrols, and drives next."
car "secrets $PIN_B $FOB $SHARE_B | ui gbctl enrol --recovery-to-stdout | grep ^ENROL"
check_has "driver B enrolled" "ENROL result=ok driver=2"
car "ui gbctl logout 1; signin 2 $PIN_B $FOB $SHARE_B"
check_has "driver B logged in" "LOGIN driver=2 wrapper=phone result=ok"
car 'nav navapp put GBDEMO-NAV-B 2 | tail -n 1; phone phonesync put contacts GBDEMO-PH-B 2 | tail -n 1'
say "The apps see only the driver at the wheel: B's history, never A's."
car 'nav navapp list; nav navapp get GBDEMO-NAV-A-0001'
check_has "the navigation app lists driver B's history" "GBDEMO-NAV-B-0001"
check_not "driver A's history is not visible while B drives" 'value="GBDEMO-NAV-A'
say "Someone tries driver A's phone with a wrong PIN:"
car "ui gbctl logout 2; secrets 000000 $FOB $SHARE_A | ui gbctl login 1 phone"
check_has "a wrong PIN does not open driver A's vault (keyd refuses it)" "wrapper=phone result=ecrypto"
frame 01-two-drivers
pause

# ---------------------------------------------------------------------- S2
chapter "S2: A LOST PHONE, THEN THE PARKED CAR'S DISKS"
say "Driver A lost their phone: they log in with the recovery code from enrolment,"
say "and pair a new phone. The old phone's share stops working."
car "secrets $PIN_A $FOB $RC_A | ui gbctl login 1 recovery"
check_has "driver A logged in with the recovery code" "wrapper=recovery result=ok"
keyd_secrets
cp "$OUT/keyd-secrets.lst" "$OUT/keyd-secrets-before.lst"
car "secrets $SHARE_A2 | ui gbctl replace-phone"
check_has "driver A's new phone replaced the lost one" "REPLACE_PHONE result=ok"
car "ui gbctl logout 1; secrets $PIN_A $FOB $SHARE_A | ui gbctl login 1 phone"
check_has "the lost phone no longer opens the vault (keyd refuses it)" "wrapper=phone result=ecrypto"
car "signin 1 $PIN_A $FOB $SHARE_A2; nav navapp list; ui gbctl ignition-off"
check_has "the new phone works, and A's data is all there" "count=3"
say "The vault's encryption, as the filesystem reports it: each driver's folder is"
say "an encryption domain of its own, and with the car off both are locked."
# shellcheck disable=SC2016 # expands on the car
car 'for d in 001 002; do echo "v/$d domain $(fsencrypt -p /data/vault/v/$d -c get)"; done; fsencrypt -p /data/vault -c query-all'
check_has "driver A's folder is encryption domain 1" "v/001 domain 1"
check_has "driver B's folder is encryption domain 2" "v/002 domain 2"
has "1 LOCKED" && has "2 LOCKED"
check "with the car off, both domains are locked" $?
check_not "driver B's history is not visible to driver A" "GBDEMO-NAV-B"
say ""
say "The car is parked. Someone with the hardware copies its disks and searches them"
say "for the drivers' data, the same search that found it on the plain head unit."
snapshot s2-parked
keyd_secrets
host "$CARVE" -l "$MARKERS" -z 4096 -n 3 "$OUT/s2-parked/vault.img"
printf '%s\n' "$LAST" > "$OUT/gbcarve-s2-vault-nonzero.txt"
n=$(printf '%s\n' "$LAST" | sed -n 's/^RESULT FOUND: 0 matches, \([0-9]*\) nonzero blocks$/\1/p')
[ "$LAST_RC" != 2 ] && [ "${n:-0}" -gt 0 ]
check "the vault disk holds written data (${n:-0} nonzero 4096-byte blocks), none of it a marker" $?
carve s2-vault "$OUT/s2-parked/vault.img" "$MARKERS"
check_has "parked car: no driver data on the vault disk (it is encrypted)" "RESULT NONE"
carve s2-system "$SYSDISK" "$MARKERS"
check_has "parked car: no driver data on the system disk (logs, state)" "RESULT NONE"
say "What does make the vaults readable is on the keystore disk: the device secret and"
say "each driver's wrapped key. (TEST BUILD ONLY: keyd exported them so we can search.)"
carve s2-keystore "$OUT/s2-parked/keystore.img" "$OUT/keyd-secrets.lst"
# Every secret keyd has written is found but one: keyd's list only grows,
# and the one missing must be from before the phone replacement, which
# destroyed the lost phone's wrapper.
miss=$(sed -n 's/^none  hex pattern on list line \([0-9]*\) .*/\1/p' "$OUT/gbcarve-s2-keystore.txt")
old=0
for l in $miss; do
    grep -qxF "$(sed -n "${l}p" "$OUT/keyd-secrets.lst")" "$OUT/keyd-secrets-before.lst" && old=$((old + 1))
done
[ "$(printf '%s\n' "$miss" | grep -c .)" = 1 ] && [ $old = 1 ] && has "RESULT FOUND"
check "parked car: every key keyd holds is on the keystore disk (what a handover must destroy); the one secret not found is the lost phone's wrapper, from before the replacement" $?
carve s2-vault-keys "$OUT/s2-parked/vault.img" "$OUT/keyd-secrets.lst"
check_has "parked car: none of keyd's stored secrets on the vault disk" "RESULT NONE"
carve s2-system-keys "$SYSDISK" "$OUT/keyd-secrets.lst"
check_has "parked car: none of keyd's stored secrets on the system disk" "RESULT NONE"
frame 02-parked
pause

# ---------------------------------------------------------------------- S3
chapter "S3: A MALICIOUS APP"
say "Driver A is back. A downloaded app tries to read the contacts, pose as the"
say "vault, unlock a vault, read the keystore disk raw, and run a dropped program (a script)."
car "signin 1 $PIN_A $FOB $SHARE_A2"
car 'printf "#!/bin/sh\necho DROPPED-BINARY-RAN\n" > /tmp/dropped; chmod 755 /tmp/dropped
untrusted /tmp/dropped; echo "dropped exit $?"; rm -f /tmp/dropped'
check_has "the dropped program is refused (the app cannot read /data: no disk-driver channel)" "Operation not permitted"
check_not "the dropped program never ran" "DROPPED-BINARY-RAN"
car 'untrusted malapp all --raw /dev/hd2 --hold 5; echo "malapp exit $?"'
check_has "the app cannot read the contacts" "read class=contacts action=list verdict=denied"
check_has "the app cannot pose as the vault" "attach path=/dev/vault/nav verdict=denied"
check_has "the app cannot read the keystore disk" "raw device=/dev/hd2 verdict=denied"
check_has "sentryd killed the app (L3)" "malapp exit 137"
frame 03-malapp
pause

# ---------------------------------------------------------------------- S4
chapter "S4: CRASHES WITH DRIVER DATA IN MEMORY"
say "QNX's dumper writes a core file when a program crashes. For a downloaded app"
say "that is allowed: here is one, holding 64 KiB of its own data, and its core."
car 'untrusted crasher GBDEMO-APPMEM 64 1 segv; echo "crasher exit $?"; ls /data/var/dumper'
check_has "the downloaded app crashed and was dumped (the control)" "crasher.core"
# The carve's own control: the same search that must find nothing below
# finds the downloaded app's memory in that core, on the same disk.
"$SSH" sync > /dev/null 2>&1
printf 'GBDEMO-APPMEM\n' > "$OUT/control.lst"
carve s4-system-control "$SYSDISK" "$OUT/control.lst"
check_has "gbcarve finds the downloaded app's memory in its core on the system disk (the search works there)" 'FOUND "GBDEMO-APPMEM" ascii'
say "The navigation app is given driver data. The same crash under its identity:"
car 'rm -f /data/var/dumper/*; nav crasher GBDEMO-CRASH 64 1 segv; echo "crasher exit $?"; sleep 2; ls /data/var/dumper | wc -l'
check_has "the crash under the navigation app's identity happened" "crasher exit 139"
check "dumper may not read the navigation app's memory: no core file" "$(printf '%s\n' "$LAST" | tail -n 1 | grep -qx ' *0' && echo 0 || echo 1)"
say "keyd holds every unlocked driver's keys. Driver A is logged in; keyd crashes."
car "signin 1 $PIN_A $FOB $SHARE_A2 | cut -c1-40"
car 'pidin -f a_n | grep keyd_t; slay -s SEGV keyd > /dev/null; sleep 5; pidin -f a_n | grep keyd_t; ls /data/var/dumper | wc -l'
[ "$(printf '%s\n' "$LAST" | grep -c keyd_t)" = 2 ] &&
    [ "$(printf '%s\n' "$LAST" | grep keyd_t | awk '{print $1}' | uniq | wc -l)" = 2 ]
check "keyd crashed and SLM started a new one" $?
check "dumper may not read keyd's memory: no core file" "$(printf '%s\n' "$LAST" | tail -n 1 | grep -qx ' *0' && echo 0 || echo 1)"
"$SSH" sync > /dev/null 2>&1
keyd_secrets
carve s4-system "$SYSDISK" "$MARKERS"
check_has "no driver data from the crashes on the system disk" "RESULT NONE"
carve s4-system-keys "$SYSDISK" "$OUT/keyd-secrets.lst"
check_has "none of keyd's keys on the system disk" "RESULT NONE"
frame 04-crash
pause

# ---------------------------------------------------------------------- S5
chapter "S5: GRABBING THE KERNEL TRACE"
say "First the driver signs in, so a vault is open and the lock is something to see:"
say "vaultd returns elocked both in lockdown and when no vault is open, so the lock"
say "is only proven if a vault was open just before."
car "signin 1 $PIN_A $FOB $SHARE_A2 | cut -c1-40; nav navapp list | tail -n 1"
check_has "driver A's vault is open before the trace grab" "count=3"
say "An app tries to take the kernel trace, which is what the monitor watches."
car 'untrusted tracegrab start 2; echo "tracegrab exit $?"'
check_has "the app cannot take the trace" "TRACEGRAB start verdict=denied"
say "Trying to take the monitor's trace is critical (R02): sentryd locks every vault (L4)."
car 'sleep 1; nav navapp list'
check_has "the open vault is locked after the trace grab (L4)" "result=elocked"
say "The driver logs in again to open their vault."
car "signin 1 $PIN_A $FOB $SHARE_A2 | cut -c1-40; nav navapp list | tail -n 1"
check_has "driver A's vault opens again after a fresh login" "count=3"
frame 05-trace
pause

# ---------------------------------------------------------------------- S6
chapter "S6: THE MONITOR STOPS, THEN LOSES EVENTS"
say "First, the monitor itself is stopped. vaultd hears no heartbeat from it, and"
say "locks every vault on its own within 3 periods."
car 'slmctl "stop gb-sentryd"; sleep 3; nav navapp list'
check_has "with the monitor stopped, vaultd locks every vault by itself" "result=elocked"
say "Then a monitor that cannot keep up: sentryd restarted with only two trace"
say "buffers (a test option). It loses events even with the car's normal activity,"
say "reports the drop gap (R12), orders every vault locked (L4), and lists every"
say "process that started or ended while it could not see."
car 'on -T sentryd_t -u 114:114 sentryd -b /proc/boot/sentry_baseline.conf -s /data/glovebox/st-sentry -f 200 -B 2 >> /data/glovebox/log/sentryd/sentryd-B2.log 2>&1 &
sleep 8; ui gbctl sentry-status'
printf '%s\n' "$LAST" | grep -q 'drops=[1-9]'
check "the two-buffer monitor reports lost events" $?
say "Meanwhile an app keeps making a refused request. Five refusals in 10 s is a"
say "probing burst (R10): sentryd kills it (L3)."
car 'untrusted flooder 50 2; echo "flooder exit $?"; sleep 2
slay -f sentryd > /dev/null 2>&1; sleep 1; slmctl "start gb-sentryd"; echo "sentryd back under SLM"'
check_has "sentryd killed the app making refused requests" "flooder exit 137"
say "The driver logs in again once the monitor is healthy."
car "signin 1 $PIN_A $FOB $SHARE_A2"
check_has "driver A can log in again after the lockdown" "result=ok"
frame 06-flood
pause

# ------------------------------------------------------------------ canary
chapter "THE MONITOR'S CANARY KILLED"
say "canaryd proves the monitor still sees events: sentryd must see its event every"
say "period. Someone kills it. sentryd notices the silence, goes BLIND and locks the"
say "vaults (L4). SLM restarts canaryd; once the monitor is healthy, the driver logs in."
car 'slay -s KILL canaryd; sleep 12; pidin -f a_n | grep canaryd_t; nav navapp list'
check_has "SLM restarted canaryd" "canaryd_t"
check_has "the vaults are locked after the canary went quiet (L4)" "result=elocked"
car "signin 1 $PIN_A $FOB $SHARE_A2"
check_has "driver A can log in again once the monitor is healthy" "result=ok"
frame 07-canary
pause

# ---------------------------------------------------------------- handover
chapter "HANDOVER: THE CAR IS SOLD"
say "The owner removes driver B, then hands the car over. Each erased vault gets a"
say "signed erase certificate in the audit log; the next boot erases the disks."
car "secrets $PIN_A $FOB $SHARE_A2 | ui gbctl remove-driver 2 --yes"
check_has "driver B removed, with an erase certificate" "REMOVE_DRIVER driver=2 result=ok certificates=1"
car "secrets $PIN_A $FOB $SHARE_A2 | ui gbctl handover --yes; ui gbctl list"
check_has "handover accepted, with an erase certificate" "HANDOVER result=ok certificates=1"
check_has "until the erase, the car will not list drivers" "DRIVERS result=ebusy"
car "secrets $PIN_A $FOB $SHARE_A2 | ui gbctl login 1 phone; secrets $PIN_N $FOB $SHARE_N | ui gbctl enrol --recovery-to-stdout | grep ^ENROL"
check_has "until the erase, the old owner cannot log in" "wrapper=phone result=ebusy"
check_has "until the erase, nobody can enrol" "ENROL result=ebusy"
keyd_secrets
reboot_car
car 'cat /data/glovebox/log/boot/gbmaint.log | tail -n 2'
check_has "the boot-time erase ran" "erase done"
say ""
say "The new owner's mechanic copies the disks again and searches them:"
snapshot after-handover
carve after-vault "$OUT/after-handover/vault.img" "$MARKERS"
check_has "after handover: no driver data on the vault disk" "RESULT NONE"
carve after-keystore "$OUT/after-handover/keystore.img" "$OUT/keyd-secrets.lst"
check_has "after handover: none of the old keys on the keystore disk" "RESULT NONE"
carve after-vault-keys "$OUT/after-handover/vault.img" "$OUT/keyd-secrets.lst"
check_has "after handover: none of the old keys on the vault disk" "RESULT NONE"
carve after-system "$SYSDISK" "$MARKERS"
check_has "after handover: no driver data on the system disk" "RESULT NONE"
carve after-system-keys "$SYSDISK" "$OUT/keyd-secrets.lst"
check_has "after handover: none of the old keys on the system disk" "RESULT NONE"
keyd_secrets_as_text
carve after-system-keys-text "$SYSDISK" "$OUT/keyd-secrets-text.lst"
check_has "after handover: none of the old keys on the system disk as hex text either" "RESULT NONE"
say "The new owner enrols. The car is theirs, with nothing of the old drivers."
car "secrets $PIN_N $FOB $SHARE_N | ui gbctl enrol --recovery-to-stdout | grep ^ENROL; signin 1 $PIN_N $FOB $SHARE_N; nav navapp list"
check_has "the new owner enrols" "ENROL result=ok driver=1 owner=1"
check_has "the new owner's vault is empty" "count=0"
frame 08-handover
pause

# ---------------------------------------------------------------------- S7
chapter "S7: A COMPROMISED SERVICE CANNOT FORGE ANOTHER'S RECORDS"
say "The audit log is the car's record of every security event. Suppose an"
say "attacker gets a downloaded app running, or takes over a service. Can they"
say "write a false record, or hide a real one? The spoofprobe tool tries, over"
say "the same client path the real apps use; each forgery is refused before it"
say "could reach the log."
say ""
say "A downloaded app is not even allowed to open the audit device:"
car "untrusted spoofprobe connect-audit"
check_has "a downloaded app cannot connect to the audit log (secpol)" "SPOOF connect-audit REFUSED result=eperm open_failed=1"
say "The rest run with keyd's own identity, as if keyd itself were compromised:"
car "as_keyd spoofprobe append-wrong-role"
check_has "keyd cannot append a record (only the monitor forwards records)" "SPOOF append-wrong-role REFUSED result=eperm errno=1"
car "as_keyd spoofprobe forge-source"
check_has "keyd cannot post a record as another service (the source is checked)" "SPOOF forge-source REFUSED result=einval errno=22"
car "as_keyd spoofprobe forge-erase-done"
check_has "keyd cannot fake an auditd-only event (an erase record)" "SPOOF forge-erase-done REFUSED result=einval errno=22"
car "as_keyd spoofprobe forge-sig"
check_has "keyd cannot forge the seal auditd puts on each record" "SPOOF forge-sig REFUSED result=einval errno=22"
say ""
say "The caller's type comes from the kernel, not the message, so it cannot be"
say "faked; auditd alone signs and chains each record. The whole log is verified"
say "next."
frame 08b-spoof
pause

# ---------------------------------------------------------------------- S8
chapter "S8: THE AUDIT LOG"
say "Everything above is in the car's audit log: every record signed and chained."
say "A copy is checked against the key fingerprint the car reports."
"$SSH" 'cat /data/glovebox/audit/log' > "$OUT/audit.log" 2> /dev/null
host "$BIN/gbverify/gbverify" -f "$FP" "$OUT/audit.log"
printf '%s\n' "$LAST" > "$OUT/gbverify-audit.txt"
check_has "the car's audit log verifies against its key" "OK "
"$BIN/gbverify/gbverify" -f "$FP" -v "$OUT/audit.log" > "$OUT/audit-records.txt" 2>&1
count() { grep -c -- "$1" "$OUT/audit-records.txt"; }
say "What the log recorded:"
for p in " ENROL " " LOGIN_OK " " LOGIN_FAIL " " VAULT_ACCESS_DENIED " 'detail="L3 kill done"' \
    " DROP_GAP " " CANARY_MISS " 'detail="L4 lockdown sent' " ERASE_CERT " " ERASE_DONE "; do
    printf '   %-28s %s\n' "$(echo "$p" | sed 's/detail=//; s/"//g')" "$(count "$p")"
done
[ "$(count " LOGIN_FAIL ")" -ge 2 ]
check "the log has the two failed logins (wrong PIN, lost phone)" $?
[ "$(count 'detail="L3 kill done"')" -ge 2 ]
check "the log has both L3 kills (malapp, flooder)" $?
[ "$(count " DROP_GAP ")" -ge 1 ] && [ "$(count " CANARY_MISS ")" -ge 1 ]
check "the log has the drop gap (S6) and the canary miss" $?
[ "$(count 'L4 lockdown sent .* rule=R02')" -ge 1 ] && [ "$(count 'L4 lockdown sent .* rule=R12')" -ge 1 ]
check "the log has sentryd's lockdown orders for the trace grab (R02) and the drop gap (R12)" $?
[ "$(count 'LOCKDOWN src=vaultd .*ordered by sentryd: reason 2,')" -ge 1 ] &&
    [ "$(count 'LOCKDOWN src=vaultd .*ordered by sentryd: reason 13,')" -ge 1 ]
check "the log shows vaultd took the trace-grab and canary lockdowns" $?
[ "$(count " ERASE_CERT ")" -ge 2 ] && [ "$(count " ERASE_DONE ")" -ge 1 ]
check "the log has the erase certificates and the boot-time erase" $?
# The flood rule (R11) counts every type, so a burst of the demo's own ssh
# logins or root commands can be named in a HIGH FLOOD record; sentryd acts
# (L2, L3) only on app types, and that is what is checked: for any other
# type it logs the action as "not taken".
grep -E 'rule=R11' "$OUT/audit-records.txt" | grep -vE 'type="(untrusted_app_t|navapp_t|phonesync_t)"' |
    sed 's/^/   (named only) /'
! grep -E 'detail="L[23] (throttle|kill) (done|failed|not needed)' "$OUT/audit-records.txt" |
    grep -qvE 'type="(untrusted_app_t|navapp_t|phonesync_t)"'
check "sentryd throttled or killed only apps, never the demo's own shell or logins" $?
! grep -q 'GBDEMO' "$OUT/audit-records.txt"
check "the log holds no driver data" $?

say ""
say "Someone edits one record in a copy of the log to hide what happened:"
cp "$OUT/audit.log" "$OUT/audit-tampered.log"
# the low bit of the byte at offset 40000 flipped, in place
b=$(od -An -tu1 -j 40000 -N 1 "$OUT/audit-tampered.log" | tr -d ' ')
# shellcheck disable=SC2059 # the format is the octal escape of the new byte
printf "\\$(printf '%03o' $((b ^ 1)))" |
    dd of="$OUT/audit-tampered.log" bs=1 seek=40000 count=1 conv=notrunc 2> /dev/null
host "$BIN/gbverify/gbverify" -f "$FP" "$OUT/audit-tampered.log"
printf '%s\n' "$LAST" > "$OUT/gbverify-tampered.txt"
[ "$LAST_RC" = 1 ] && has "FAULT"
check "the changed copy fails, naming the record" $?
"$BIN/gbconsole/gbconsole" -f "$FP" -1 -g 40x150 "$OUT/audit-tampered.log" > "$OUT/frames/09-tampered.txt" 2>&1
frame 09-final
stop_feed
demo_end
