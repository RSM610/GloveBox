#!/bin/sh
# s2_snapshot.sh - scenario S2 (tab 7): copy the guest's raw vault and
# keystore disks, so gbcarve can search them on the host.
#
#   tests/scenarios/s2_snapshot.sh <vm dir> <label> <out dir>
#
# Copies <vm dir>/vault.img and <vm dir>/keystore.img to
# <out dir>/<label>-vault.img and <out dir>/<label>-keystore.img and
# records their SHA-256 in <out dir>/<label>.sha256. Take "before" after
# enrolling and writing (fetch keyd's -X export list too), and "after" once
# the handover and the reboot through gbmaint are done:
#
#   gbcarve -l export.list before-keystore.img   # exit 1: found
#   gbcarve -l export.list after-keystore.img    # exit 0: nothing
#   gbcarve -l markers.list -z 4096 after-vault.img
#
# The guest must be shut down first (ssh.sh shutdown), so QEMU has written
# everything and nothing changes during the copy; the script refuses while
# the QEMU pid in <vm dir>/output/qemu.pid is alive.
#
# SPDX-License-Identifier: Apache-2.0
set -eu

if [ $# -ne 3 ]; then
    echo "usage: $0 <vm dir> <label> <out dir>" >&2
    exit 2
fi
vm=$1 label=$2 out=$3
case $label in
*/* | '' | .*) echo "$0: label must be a plain name" >&2; exit 2 ;;
esac

pidf=$vm/output/qemu.pid
if [ -f "$pidf" ] && kill -0 "$(cat "$pidf")" 2>/dev/null; then
    echo "$0: QEMU is still running (pid $(cat "$pidf")); shut the guest down first" >&2
    exit 1
fi

mkdir -p "$out"
for d in vault keystore; do
    src=$vm/$d.img
    [ -f "$src" ] || { echo "$0: $src not found" >&2; exit 1; }
    cp --sparse=never "$src" "$out/$label-$d.img"
done
(cd "$out" && sha256sum "$label-vault.img" "$label-keystore.img") > "$out/$label.sha256"
cat "$out/$label.sha256"
