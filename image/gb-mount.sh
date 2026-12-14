#!/bin/sh
# gb-mount.sh - mount the vault partition and hand the Glovebox devices to
# their services' users (image/README.md). SLM runs it once per boot, after
# gbmaint and before vaultd and keyd, as root in slm_t.
#
#   - /dev/hd1, the vault partition, is mounted at /data/vault as an
#     encrypted QNX6 filesystem (crypto=enable), nosuid and noexec. The
#     mountpoint is gb-vaultd's: fs_crypto_domain_*() needs the caller to be
#     in the group that owns the mountpoint, so vaultd needs no root. A
#     partition with no filesystem is not formatted here (gb-provision.sh
#     does that once), so a boot never wipes a vault it cannot read: exit 1,
#     and vaultd and keyd do not start (fail closed).
#   - /dev/hd2, the raw keystore partition, becomes gb-keyd's, mode 0600:
#     keyd opens it only when it is its own with no group or other access.
#
# devb keeps a device node's owner only until it restarts, so this runs on
# every boot.
#
# SPDX-License-Identifier: Apache-2.0
set -eu
VAULT_DEV=/dev/hd1
KS_DEV=/dev/hd2
MNT=/data/vault

fail() { echo "gb-mount: $*" >&2; exit 1; }

if ! mount | grep -q " on $MNT "; then
    mkdir -p "$MNT" || fail "cannot make $MNT"
    mount -t qnx6 -o crypto=enable,nosuid,noexec "$VAULT_DEV" "$MNT" ||
        fail "cannot mount $VAULT_DEV on $MNT (not provisioned? see gb-provision.sh)"
fi
{ chown gb-vaultd:gb-vaultd "$MNT" && chmod 0700 "$MNT"; } || fail "cannot hand $MNT to gb-vaultd"
# /data/vault is vaultd's: a symlink there would make the chown and chmod
# below act on its target as root, so it is refused (vaultd starts after
# this script, so nothing can swap it in between)
[ ! -L "$MNT/v" ] || fail "$MNT/v is a symlink: refused"
[ -d "$MNT/v" ] || mkdir "$MNT/v" || fail "cannot make $MNT/v"
{ chown gb-vaultd:gb-vaultd "$MNT/v" && chmod 0700 "$MNT/v"; } || fail "cannot hand $MNT/v to gb-vaultd"
{ chown gb-keyd:gb-keyd "$KS_DEV" && chmod 0600 "$KS_DEV"; } || fail "cannot hand $KS_DEV to gb-keyd"
exit 0
