#!/bin/sh
# gb-provision.sh - make a car's Glovebox disks and state new (image/README.md).
# Run once as root on a fresh image, then reboot. EVERYTHING on the vault
# and keystore partitions and in /data/glovebox is lost.
#
#   - stops the Glovebox SLM components and unmounts the vault
#   - zeroes the keystore partition (keyd makes a blank keystore, epoch 1)
#   - makes a new QNX6 filesystem on the vault partition
#   - writes a new device identity at epoch 1 (32 random hex digits)
#   - empties every service's state directory, keeping its owner and mode
#
#   gb-provision.sh --yes
#
# SPDX-License-Identifier: Apache-2.0
set -eu
VAULT_DEV=/dev/hd1
KS_DEV=/dev/hd2
MNT=/data/vault
GB=/data/glovebox

[ "${1:-}" = --yes ] || { echo "usage: $0 --yes   (erases every Glovebox disk and state)" >&2; exit 2; }
fail() { echo "gb-provision: $*" >&2; exit 1; }

for c in gb-sentryd gb-canaryd gb-keyd gb-vaultd gb-auditd; do
    slmctl "stop $c" >/dev/null 2>&1 || true # not running is fine
done
slay -f sentryd canaryd keyd vaultd auditd >/dev/null 2>&1 || true
sleep 1
umount "$MNT" 2>/dev/null || true
# never make a filesystem under a mounted vault
if mount | grep -q " on $MNT "; then fail "$MNT is still mounted: not provisioning"; fi

dd if=/dev/zero of="$KS_DEV" bs=4k count=256 2>/dev/null || fail "cannot zero $KS_DEV"
mkqnx6fs -q "$VAULT_DEV" || fail "mkqnx6fs $VAULT_DEV failed"

id=$(dd if=/dev/random bs=16 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
[ ${#id} -eq 32 ] || fail "no random device id"
{ printf '%s\n1\n' "$id" > "$GB/identity.new" && chmod 0644 "$GB/identity.new" &&
    mv "$GB/identity.new" "$GB/identity"; } || fail "cannot write $GB/identity"

for d in audit st-audit st-vault st-keyd st-sentry; do
    rm -rf "${GB:?}/$d/"* "$GB/$d/".[!.]* 2>/dev/null
done
rm -f "$GB/gbmaint/"* "$GB/log/"*/*
echo "gb-provision: done; reboot now (shutdown -S reboot)"
