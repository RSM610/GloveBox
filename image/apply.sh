#!/bin/sh
# apply.sh - put Glovebox's image configuration into a mkqnximage folder
# (image/README.md). It writes only local/snippets; build the image after
# with the mkqnximage command it prints.
#
#   image/apply.sh <mkqnximage folder> test|release [x86_64|aarch64le]
#
# test:    the debug-export keyd (keyd -X, scenario S2) and every app,
#          including the attack apps; qconn stays.
# release: the release keyd (no export code), the benign apps only, and
#          mkqnximage's SLM configuration without qconn.
#
# Binaries come from this repository's build/qnx-<arch>/bin (and
# build/qnx-<arch>-debug-export/bin/keyd for test): build them first.
#
# SPDX-License-Identifier: Apache-2.0
set -eu

usage() { echo "usage: $0 <mkqnximage folder> test|release [x86_64|aarch64le]" >&2; exit 2; }
{ [ $# -ge 2 ] && [ $# -le 3 ]; } || usage
VM=$1 MODE=$2 ARCH=${3:-x86_64}
case $MODE in test | release) ;; *) usage ;; esac
case $ARCH in x86_64 | aarch64le) ;; *) usage ;; esac

REPO=$(cd "$(dirname "$0")/.." && pwd)
IMG=$REPO/image
BIN=$REPO/build/qnx-$ARCH/bin
DBG=$REPO/build/qnx-$ARCH-debug-export/bin
VM=$(cd "$VM" 2> /dev/null && pwd) || { echo "$0: no folder $1" >&2; exit 1; }
SNIP=$VM/local/snippets
[ -d "$VM/local" ] || { echo "$0: $VM has no local/ folder (not a mkqnximage folder?)" >&2; exit 1; }

SERVICES="auditd vaultd canaryd sentryd gbmaint gbctl"
APPS="navapp phonesync"
[ "$MODE" = test ] && APPS="$APPS malapp crasher tracegrab flooder spoofprobe"
missing=0
for b in $SERVICES $APPS; do
    [ -x "$BIN/$b" ] || { echo "$0: $BIN/$b not built" >&2; missing=1; }
done
if [ "$MODE" = test ]; then
    KEYD=$DBG/keyd
else
    KEYD=$BIN/keyd
    if strings "$KEYD" | grep -q KEYD-DEBUG-EXPORT; then
        echo "$0: $KEYD has the debug export: rebuild keyd without DEBUG_EXPORT" >&2
        missing=1
    fi
fi
[ -x "$KEYD" ] || { echo "$0: $KEYD not built" >&2; missing=1; }
[ $missing = 0 ] || exit 1

mkdir -p "$SNIP"
# The fixed snippets.
for f in uids.custom passwd_file.custom group_file.custom profile.custom \
         data_files.custom slm.custom 'ifs_start.~30.builtin'; do
    cp "$IMG/snippets/$f" "$SNIP/$f"
done

# Per-mode definitions used by slm.custom.
{
    if [ "$MODE" = test ]; then
        # In RAM: the test-only list never reaches a disk the demo carves.
        echo "#define __GB_KEYD_EXTRA__ -X /dev/shmem/gb-keyd-export.list"
    else
        echo "#define __GB_KEYD_EXTRA__"
    fi
    echo "#define __GB_SENTRYD_EXTRA__"
} > "$SNIP/definitions.custom"

# sentryd's baseline. The test image ships policy/sentry_baseline.conf as
# is; the release image drops the test-only start types (test_t, the unit
# tests; user_root_t, the root ssh shell; qconn_t, never started there) so
# that on a car any of them is an unexpected type and fires R06.
if [ "$MODE" = test ]; then
    BASELINE=$REPO/policy/sentry_baseline.conf
else
    BASELINE=$SNIP/sentry_baseline.conf
    grep -vE '^start (test_t|user_root_t|qconn_t)$' \
        "$REPO/policy/sentry_baseline.conf" > "$BASELINE"
fi

# The boot image (IFS): the Glovebox binaries, their scripts and the
# libraries they load that the image does not already put there. With
# pathtrust on, only the IFS is trusted, so everything Glovebox runs comes
# from here, and anything dropped on /data is untrusted (noexec on /data
# in the release image is what stops it running: JUDGE.md, "Limits").
{
    echo "# Written by GloveBox/image/apply.sh ($MODE, $ARCH): Glovebox in the boot image."
    for b in $SERVICES $APPS; do
        echo "[uid=0 gid=0 perms=0555] $b=$BIN/$b"
    done
    echo "[uid=0 gid=0 perms=0555] keyd=$KEYD"
    echo "[uid=0 gid=0 perms=0555] gb-mount.sh=$IMG/gb-mount.sh"
    echo "[uid=0 gid=0 perms=0555] gb-provision.sh=$IMG/gb-provision.sh"
    echo "[uid=0 gid=0 perms=0444] sentry_baseline.conf=$BASELINE"
    echo "[uid=0 gid=0 perms=0555] libsecpolev.so.1=lib/libsecpolev.so.1"
    echo "[uid=0 gid=0 perms=0555] libfscrypto.so.1=usr/lib/libfscrypto.so.1"
    echo "[uid=0 gid=0 perms=0555] mkqnx6fs=sbin/mkqnx6fs"
} > "$SNIP/ifs_files.custom"

# The system partition: tools for test images only.
{
    echo "# Written by GloveBox/image/apply.sh ($MODE, $ARCH)."
    if [ "$MODE" = test ]; then
        echo "# fsencrypt: to look at encryption domains by hand (S1)."
        echo "[uid=0 gid=0 perms=0755] bin/fsencrypt=sbin/fsencrypt"
    fi
} > "$SNIP/system_files.custom"

: "${QNX_HOST:?source qnxsdp-env.sh first}"
MKQ=$(dirname "$(dirname "$QNX_HOST")")/common/mkqnximage/snippets

# Both modes: procnto with -P 20s, so a thread without the priority ability
# (every app) stays below 20, under sentryd's threads (20-40, which hold
# the ability: glovebox.secpol). The s makes a higher request use 19
# instead of failing, so no platform program stops for asking.
SRC=$MKQ/boot.builtin
[ -f "$SRC" ] || { echo "$0: cannot find mkqnximage's boot.builtin" >&2; exit 1; }
sed 's/__EXTRA_PROC_OPTIONS__$/__EXTRA_PROC_OPTIONS__ -P 20s/' "$SRC" > "$SNIP/boot.builtin"
grep -q -- '-P 20s$' "$SNIP/boot.builtin" ||
    { echo "$0: could not add -P 20s to procnto in $SNIP/boot.builtin" >&2; exit 1; }

# Release: mkqnximage's SLM configuration without qconn (no remote debug
# agent in a car) and without dumper (no core files of anything in a car).
# Test images keep mkqnximage's own: S4 shows a downloaded app's core.
rm -f "$SNIP/slm.builtin"
if [ "$MODE" = release ]; then
    awk '/<SLM:component name="(qconn|dumper)">/ { skip = 1 }
         !skip { print }
         skip && /<\/SLM:component>/ { skip = 0 }' "$MKQ/slm.builtin" > "$SNIP/slm.builtin"
    if grep -qE 'name="(qconn|dumper)"' "$SNIP/slm.builtin"; then
        echo "$0: qconn or dumper is still in $SNIP/slm.builtin" >&2
        exit 1
    fi
fi

SECDATA=nosuid
[ "$MODE" = release ] && SECDATA=noexec
if [ "$MODE" = test ]; then
    POLICIES="policy/glovebox.secpol policy/glovebox-learned.secpol policy/glovebox-test-launch.secpol"
else
    POLICIES="policy/glovebox.secpol policy/glovebox-learned.secpol"
fi
if [ "$MODE" = test ]; then
    PART=3 THEN="Then provision the car once: gb-provision.sh --yes; shutdown -S reboot (demo/demo.sh does this itself)."
else
    PART=6 THEN="Then add start.sh and ssh.sh (CODELAB.md, Part 2) and run demo/release-check.sh: it provisions and checks the image."
fi
cat <<EOF
apply.sh: $MODE configuration written to $SNIP.
Build the image (CODELAB.md, Part $PART), after sourcing qnxsdp-env.sh:
  cat $POLICIES > $VM/glovebox-$MODE.secpol
  cd $VM && mkqnximage --type=qemu --arch=$ARCH --slm=yes --pathtrust=yes --secure-data=$SECDATA \\
      --secpol=secure --policy=\$PWD/glovebox-$MODE.secpol --ssh-ident=\$PWD/id_ed25519.pub \\
      --data-size=512 --ram=2G --clean --noprompt
$THEN
To learn the policy again instead, see policy/README.md (stage 1 builds with --secpol=open).
EOF
