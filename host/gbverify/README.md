# gbverify (H2)

Checks a copy of the car's audit log on the host. It reads `audit.log`, checks the header, then each record's signature, hash chain and `seq` (with `lib/gbaudit`, the same code auditd writes with), and names the first bad record and the kind of break. Tests: UT-H2-01, UT-H3-01 (tab 7); scenario S8.

| File | What |
| --- | --- |
| `gbverify.h`, `gbverify.c` | Argument parsing, anchors, the host state file, follow mode, the report |
| `main.c` | The command line: signals, then `gbv_run` |

```
gbverify (-f FINGERPRINT | -u) [-a ANCHOR] [-s STATE] [-F] [-v] LOG
```

| Option | Meaning |
| --- | --- |
| `-f` | SHA-256 fingerprint of the audit key (64 hex digits), as `AUDIT_KEY_INFO` reports it. On the car, `on -T ui_t -u 122:122 gbctl audit-key` prints it. The key in GENESIS must match. |
| `-u` | No fingerprint: the key is taken from GENESIS and printed. This only shows the log is consistent with itself; compare the printed key with the car's. |
| `-a` | A copy of auditd's anchor file. It must be signed by the log's key, and the log must reach the record it names with the same hash. A missing anchor file is `BAD_ANCHOR_FILE` (exit 1): removing it is what cutting the log back would need. |
| `-s` | This host's state file: the last record a clean run saw (seq and hash, with the key's fingerprint). The log must reach that record unchanged; after a clean run the file moves forward. A file that does not exist yet is created. |
| `-F` | Follow: keep the file open, verify and print records as they are appended, stop on SIGINT or SIGTERM. A record still being written is waited for; one still partial when the signal comes is reported as `TRUNCATED`, never as part of an `OK`. |
| `-v` | Print every record. |

Exit status: 0 verified, 1 the log or an anchor failed, 2 usage or I/O error (including a damaged state file, which the operator must look at, and a report that cannot be written; the state file then stays as it was).

Output: one line per record with `-v` or `-F`, then one result line:

```
OK 1002 records, seq 1 to 1002, key <the key's fingerprint, 64 hex digits>
FAULT BAD_SIGNATURE at record 57 (byte offset 23756): signature does not verify
FAULT FILE_SHRANK after record 40
```

Fault codes: `BAD_HEADER`, `TRUNCATED`, `BAD_RECORD`, `BAD_GENESIS`, `KEY_MISMATCH`, `BAD_SEQ`, `BAD_CHAIN`, `BAD_SIGNATURE`, `EMPTY`, `ENDS_EARLY` (from the log); `FILE_SHRANK`, `FILE_REPLACED`, `BAD_ANCHOR_FILE`, `STATE_OTHER_KEY` (around it).

Rules the code keeps:

- Whole records cut off the end leave a valid shorter log; only an anchor (`-a` or `-s`) shows it, as `ENDS_EARLY`.
- A record replaced by another one signed with the real key (on the car) chains to the record before it, so the break shows as `BAD_CHAIN` at the record after it; the line says the record named or the one before was changed. A replaced last record shows only against an anchor, as `BAD_CHAIN` at that record.
- Record numbers count from 1 from the file start; a record's own `seq` is printed with `-v`.
- Text fields from the car are printed escaped (`\xHH` for anything that is not printable ASCII, and for `"` and `\`): a log from a compromised car cannot send control sequences to the terminal.
- The log, anchor and state files are opened without following symlinks and without blocking (a FIFO in their place is refused), and must be regular files. A file that gets shorter while it is read is `FILE_SHRANK`, not an I/O error. In follow mode, anything else at the log's path (another file, or a symlink even to the same file) is `FILE_REPLACED`. The state file is written to a new temporary file, fsynced, renamed and the directory fsynced.
- Follow mode verifies what is appended; bytes already verified are not read again. A file that gets shorter, or a path that now names another file, is a fault. Run it once more without `-F` for a full check of the whole file.
