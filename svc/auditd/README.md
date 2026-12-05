# auditd (M6)

The append-only security log: every record is hash-chained to the one before it and signed with Ed25519. Path `/dev/audit`. Interface: tab 3 v1 (C0-C3, "Audit key and log file"). Record format and verification: `include/gbaudit.h`, `lib/gbaudit/` (shared with gbverify).

| File | What |
| --- | --- |
| `auditd.h`, `auditd_core.c` | Command logic (validation step 6), the signing key, the log file, the AUDIT_SELF rate limit |

Rules the code keeps:

- The signing key is made on the car at the first start, kept in its own file (0600; refused if anyone else can read it) and never leaves auditd. Record 1 is `EV_GENESIS` carrying the public key; `AUDIT_KEY_INFO` gives the key and its SHA-256 fingerprint for the host to pin.
- Every record gets the next `seq`, the SHA-256 of the previous record and an Ed25519 signature. Only auditd writes `EV_GENESIS` and `EV_ERASE_CERT` records or uses the auditd source.
- Next to the key, auditd keeps a signed anchor: the seq of the last record known to be on disk and that record's hash, moved after every fsync. Whole records cut off the end of a log would leave a valid shorter chain; the anchor is what catches that. The first anchor is written right after GENESIS, before anything else is logged; with an anchor on disk a missing log is never recreated.
- At start the whole log is verified against the key and the anchor. A record cut short after the anchor (a crash during a write) is removed; a log that ends at or before the anchor, a missing or changed anchor, or any other fault leaves the log untouched, auditd refusing appends and `AUDIT_KEY_INFO` refusing to give out the key. Every successful start logs `EV_AUDIT_START` with the seq it resumed after and the bytes of any torn record it dropped. A failed start closes the log and wipes the key from memory.
- A failed write is cut back so the chain on disk stays whole. A failed fsync stops auditd (the kernel may have dropped the unwritten pages).
- The key, anchor and log must be regular files with one link, owned by auditd's user, and not writable by anyone else (the key: not readable either). New key and anchor files are written to a fresh temporary file, fsynced, renamed, and the directory fsynced.
- `AUDIT_SIGN_CERT` logs an `EV_ERASE_CERT` record holding the certificate body, fsyncs it, then signs the certificate with the record's `seq`.
- `AUDIT_SELF` is limited to 10 in any one-second window per client; the rest are refused and logged once as `EV_REPORT_DROPPED` with their count. Drops are logged under the source that made them.
- HIGH and CRITICAL records and certificates are fsynced at once; others within a second through `auditd_tick`. The slog2 mirror is called only after a record is in the log (and fsynced, for these).
- `auditd_handle` checks the message shape again (as validation steps 1 to 5 do), so a direct call with a bad field is refused before anything is used.
- `auditd_t` is not thread-safe: the resource manager holds one mutex around every call.

There is no QNX resource manager (`auditd_main.c`) yet. `EV_ERASE_DONE` after the boot-time erase is logged once gbmaint exists.
