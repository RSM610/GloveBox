# auditd (M6)

The append-only security log: every record is hash-chained to the one before it and signed with Ed25519. Path `/dev/audit`. Interface: tab 3 v1 (C0-C3, "Audit key and log file"). Record format and verification: `include/gbaudit.h`, `lib/gbaudit/` (shared with gbverify).

| File | What |
| --- | --- |
| `auditd.h`, `auditd_core.c` | Command logic (validation step 6), the signing key, the log file, the AUDIT_SELF rate limit |

Rules the code keeps:

- The signing key is made on the car at the first start, kept in its own file (0600; refused if anyone else can read it), and auditd never gives it out. File permissions do not stop root, so root on the car can read it and sign records: a host's state file or anchor copy (gbverify `-s`, `-a`) still fails a log rewritten or cut back before the record it last saw (JUDGE.md, "Limits"). Record 1 is `EV_GENESIS` carrying the public key; `AUDIT_KEY_INFO` gives the key and its SHA-256 fingerprint for the host to pin.
- Every record gets the next `seq`, the SHA-256 of the previous record and an Ed25519 signature. Only auditd writes `EV_GENESIS` and `EV_ERASE_CERT` records or uses the auditd source.
- Next to the key, auditd keeps a signed anchor: the seq of the last record known to be on disk and that record's hash, moved after every fsync. Whole records cut off the end of a log would leave a valid shorter chain; the anchor is what catches that. If the anchor cannot move after an fsync, it is owed: a record that must be durable (a certificate, HIGH or CRITICAL) is refused with `GB_EBUSY` before anything is written, until the anchor has moved (the tick retries it); a durable record already written when the anchor fails is answered `GB_EBUSY` too, so its caller retries (the worst case is the record twice). Ordinary records are still taken.
- A first start makes the key in memory, writes the log, its GENESIS and its anchor, and writes the key file last. So a key file always has an anchor beside it: a key without an anchor means the anchor was removed, and auditd refuses to start rather than sign a fresh log with the same key. A log with more than GENESIS and no key file is never written over. A first start cut short before the key file is simply made again (with a new key, so a new fingerprint).
- The directory of the key, the anchor and the log must be auditd's own with no group or other access.
- At start the whole log is verified against the key and the anchor. Anything after the anchor that does not verify (a record cut short by a crash, or a whole garbage one where writes are not ordered) is removed; a log that ends at or before the anchor, a missing or changed anchor, or any fault at or before it leaves the log untouched, auditd refusing appends and `AUDIT_KEY_INFO` refusing to give out the key. Every successful start logs `EV_AUDIT_START` with the seq it resumed after and the bytes it dropped (HIGH when that was a whole record or more). The count is written to `<log>.torn` before the log is cut back and removed only once that START record is durable, so a crash in between cannot lose it: the next start reports it. A failed start closes the log and wipes the key from memory.
- Once auditd has stopped taking records, every refusal gives the reason it stopped: `GB_ECRYPTO` for a log or key that does not verify, `GB_EPERM` for a directory that is not private, `GB_EBUSY` or `GB_EFULL` for an I/O failure.
- A failed write is cut back so the chain on disk stays whole. A failed fsync stops auditd (the kernel may have dropped the unwritten pages).
- The key, anchor and log must be regular files with one link, owned by auditd's user, and not writable by anyone else (the key: not readable either). New key and anchor files are written to a fresh temporary file, fsynced, renamed, and the directory fsynced.
- `AUDIT_SIGN_CERT` logs an `EV_ERASE_CERT` record holding the certificate body, fsyncs it, then signs the certificate with the record's `seq`.
- `AUDIT_SELF` is limited to 10 in any one-second window per client; the rest are refused and logged once as `EV_REPORT_DROPPED` with their count. Drops are logged under the source that made them; the count of a rate slot reused while the log cannot take it is kept and logged at the next tick, and counts still open at a stop are logged before it.
- `AUDIT_SELF` takes everything keyd and vaultd may report to sentryd: while sentryd is down nothing they do goes unlogged. It refuses `EV_ERASE_DONE` (and the other auditd-only types): only auditd writes that record, from gbmaint's note (below).
- HIGH and CRITICAL records and certificates are fsynced at once; others within a second through `auditd_tick`. The slog2 mirror is called only after a record is in the log (and fsynced, for these).
- `auditd_handle` checks the message shape again (as validation steps 1 to 5 do), so a direct call with a bad field is refused before anything is used.
- `auditd_t` is not thread-safe: the resource manager holds one mutex around every call.

What the anchor cannot catch: someone who can write auditd's own directory could put back an older log together with the older anchor that matched it. The directory is private to auditd's user, and the host catches it from outside: a host state file (`gbverify -s`) remembers the last record it saw, so a log that ends before it is a fault.

## QNX side (`auditd_main.c`)

`auditd -l <log file> -k <key file> -a <anchor file> -s <state dir> [-e <gbmaint note>]`, built by `auditd.mk`.

- One channel, `audit_ch_t` at `/dev/audit`, one server thread and one tick thread (every period P: fsync and anchor, drop counts), one mutex around the core. auditd calls no other server.
- The AUDIT_SELF rate limit's client is the caller's pid.
- Every record written is mirrored as one slog2 line (buffer set `auditd`) after it is in the log. If slog2 cannot be set up, auditd runs without the mirror.
- A start that fails (a log that does not verify, a missing anchor) leaves auditd serving with appends refused, so the refusals say why.
- A devctl auditd refuses at step 3 or later is not a log record: the log holds only what its clients send and auditd's own GENESIS, AUDIT_START and certificate records, and gbverify refuses any other record from auditd. It goes to slog2 instead (stderr if slog2 could not be set up), at most 10 lines a second; the tick logs the count of the rest.
- A keyd or vaultd report refused at the AUDIT_SELF limit stays in its sender's queue and comes again, so the `EV_REPORT_DROPPED` count is of refusals at the limit, not of reports lost; a sender's own losses ride in `dropped_total`. Only Glovebox's own types may connect to `audit_ch_t` (tab 5).
- With `-e`, each start reads gbmaint's note (`svc/gbmaint`). A DONE note whose epoch is newer than any `EV_ERASE_DONE` already in the log is logged as `EV_ERASE_DONE`: source gbmaint, HIGH, aux = the epoch (u32) and the vault and keystore bytes zeroed (u64 each), little-endian. So each erase is logged once, also on a first start, and a note that is missing, unfinished or damaged logs nothing and does not stop auditd (UT-SR33-02).
