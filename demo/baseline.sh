#!/bin/sh
# baseline.sh - the "before": a simulated typical head unit, no Glovebox.
#
#   demo/baseline.sh [-y] <open guest folder> <evidence folder>
#
# On the open QNX guest (vm/: its third disk, /dev/hd2, is a plain
# 64 MiB QNX6 filesystem here), two drivers' profiles are stored the way
# a head unit without Glovebox keeps them: plain files, holding the same
# marker strings demo.sh stores in Glovebox's vaults. Then a "factory
# reset" deletes every profile, the way head units do it. A copy of the
# disk taken after the reset still holds the drivers' data: gbcarve finds
# it. demo.sh shows the same search finding nothing on Glovebox's disks.
#
# The guest is started if it is not running, and stopped at the end (it
# shares the ssh port with the Glovebox guest). -y: no pauses.
#
# Exit status: 0 every check held, 1 a check failed, 2 usage or setup.
#
# SPDX-License-Identifier: Apache-2.0
set -u
[ "${1:-}" = -y ] && { GB_DEMO_AUTO=1; shift; }
[ $# = 2 ] || { echo "usage: $0 [-y] <open guest folder> <evidence folder>" >&2; exit 2; }
VM=$(cd "$1" && pwd) || exit 2
OUT=$2
# shellcheck source=demo/lib.sh
. "$(dirname "$0")/lib.sh"
[ -x "$BIN/gbcarve/gbcarve" ] || {
    echo "$0: $BIN/gbcarve/gbcarve is missing: build the host tools first (make -f host.mk tools)" >&2
    exit 2
}
demo_start "$@"
SSH=$VM/ssh.sh
DISK=/dev/hd2 # the guest's plain data disk: $VM/plain.img
IMG=$VM/plain.img

chapter "BASELINE: a typical head unit, without Glovebox"
say "Two drivers use the car. The head unit keeps each one's navigation history,"
say "contacts and paired phones as ordinary files on its data disk."
guest_start "$VM" || { echo "cannot start the guest in $VM" >&2; echo 2 > "$OUT/.status"; exit 2; }
car "mkqnx6fs -q $DISK && mount -t qnx6 $DISK /hu && echo data disk ready"
check "the head unit's data disk is formatted and mounted" "$LAST_RC"

# shellcheck disable=SC2016 # expands on the car
car 'for d in A B; do
  p=/hu/profiles/driver-$d; mkdir -p $p
  for i in 1 2 3; do echo "GBDEMO-NAV-$d-000$i" >> $p/nav_history.txt; done
  for i in 1 2; do echo "GBDEMO-PH-$d-000$i" >> $p/contacts.txt; done
  echo "phone of driver $d" > $p/paired_devices.txt
done; sync; ls -l /hu/profiles/*; cat /hu/profiles/driver-A/nav_history.txt'
check_has "driver A's navigation history is stored" "GBDEMO-NAV-A-0001"
pause

chapter "BASELINE: factory reset"
say "The car is sold. The head unit's factory reset deletes every profile."
car 'rm -rf /hu/profiles && sync && ls -a /hu && umount /hu && echo factory reset done'
check "factory reset deleted the profiles" "$LAST_RC"
pause

chapter "BASELINE: what the next owner can read off the disk"
say "A copy of the data disk after the reset, searched for the drivers' data:"
guest_stop "$VM"
cp "$IMG" "$OUT/headunit-after-reset.img"
host "$BIN/gbcarve/gbcarve" -l "$MARKERS" -n 3 "$OUT/headunit-after-reset.img"
printf '%s\n' "$LAST" > "$OUT/gbcarve-headunit.txt"
# A marker's own line, not its name: gbcarve also lists a marker it did
# not find ("none  ...").
[ "$LAST_RC" = 1 ] && has 'FOUND "GBDEMO-NAV-A" ascii' && has 'FOUND "GBDEMO-PH-A" ascii'
check "gbcarve finds driver A's history and contacts on the disk after the factory reset" $?
has 'FOUND "GBDEMO-NAV-B" ascii' && has 'FOUND "GBDEMO-PH-B" ascii'
check "gbcarve finds driver B's history and contacts too" $?
say "Deleting files does not erase them: the next owner, a repair shop or a"
say "scrap yard can read both drivers' history and contacts off the disk."
demo_end
