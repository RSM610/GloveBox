# auditd (M6, track 1)

Signed, hash-chained audit log. Makes its Ed25519 key at first boot and logs `EV_GENESIS`; the key never leaves auditd and is not rotated at handover. Log file `/var/glovebox/audit.log`, auditd's user, mode 0600. Not started.
