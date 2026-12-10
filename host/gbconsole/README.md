# gbconsole (H3)

The live Glovebox console on the host. It runs in a terminal (plain ANSI, no libraries). It follows a copy of the car's audit log and shows four panes: the vaults, the monitor (sentryd), a timeline and the alerts. Every record it shows was verified first, with gbverify's code: signature, hash chain, `seq`, and the key pinned to the fingerprint the car reports. If the log fails, the header turns red at the record that broke, and nothing after that record is shown. Tests: UT-H3-02 (tab 7).

| File | What |
| --- | --- |
| `gbconsole.h`, `gbconsole.c` | Arguments, the model (what the records say), the status line, the screen |
| `main.c` | The terminal: follow or replay the log, read the status file, keys, redraw |
| `feed.sh` | Keeps the log copy, the status file and the key fingerprint current from the car over ssh |

```
gbconsole (-f FINGERPRINT | -u) [-S STATUS] [-r SPEED] [-p MS] [-1 [-g RxC]] LOG
```

| Option | Meaning |
| --- | --- |
| `-f` | SHA-256 fingerprint of the audit key (64 hex digits): `gbctl audit-key` on the car, or `key.txt` from `feed.sh`. |
| `-u` | Unpinned: the key comes from GENESIS. The header is yellow and says so. |
| `-S` | The status file `feed.sh` writes: the last line of `gbctl sentry-status`. A status older than 5 s is shown as stale. |
| `-r` | Replay: verify the whole log, then show its records at SPEED times their own pace (gaps are capped at 2 s). A fault shows when the replay reaches it. |
| `-p` | Follow mode: wait between reads (50 to 5000 ms, default 500). |
| `-1` | Verify the log as it is now, print one plain frame (no colour), and exit. Use it for evidence and tests. `-g` sets the frame size (default 40x132). |

Keys: `q` quits, `a` switches the timeline between the records worth reading and every record. Exit status: 0 verified, 1 tampered or broken, 2 usage or I/O error. On exit it prints one line, `OK n records verified` or `FAULT ...`.

## Live, against the QEMU guest

```
host/gbconsole/feed.sh ../vm-policy /tmp/gbfeed 2      # prints the gbconsole command line
build/host-cc-none/host/gbconsole/gbconsole -f <fingerprint> -S /tmp/gbfeed/status /tmp/gbfeed/audit.log
```

`feed.sh` keeps one sftp session open and runs `get -a` every second. That appends only the new bytes to the copy, and the car starts no process for it. It also runs one `gbctl sentry-status --every SECONDS` as `ui_t` for the whole session. Either connection is reopened if it drops, for example across a reboot. A new process per poll would add its start, its end and about 30 `ability ... used` records to the log every time. gbctl runs as `ui_t`, which needs the test-launch policy. The feed only copies the log; the console checks the copy.

## The panes

- **Header.** Green when the log verified and the key is pinned, yellow when unpinned, red on a fault. It shows the record count, the seq range, auditd's boot and the key.
- **Vaults.**
  - **State:** open for a driver, locked, or LOCKDOWN with its reason.
  - **Drivers and logins:** the owner and enrolled drivers, and failed logins.
  - **Erase:** pending after a handover, or done with its epoch and certificates.
  - **Last record:** the last record about the vaults.
  - **Where it comes from:** keyd's ENROL, LOGIN_OK, DRIVER_SWITCH, DRIVER_REMOVED, LOGIN_FAIL, IGNITION_OFF and LOCKDOWN records; vaultd's LOCKDOWN, SELF_LOCK and ERASE_CERT; gbmaint's ERASE_DONE; sentryd's L4 `lockdown sent`. vaultd's start record (`SELF_LOCK`, INFO) means every vault is locked until a fresh login; it shows as locked, not as a lockdown.
- **Monitor.** The live state from SENTRY_STATUS: healthy, suspect, blind or event gap, plus lockdown, open alerts, the canary seq and drops. The log's own view comes from MONITOR_SUSPECT and MONITOR_RECOVERED, CANARY_MISS, TRACE_BUSY and DROP_GAP. Also shown: drops lost to the trace, canary misses, L3 kills, L4 lockdowns, and services at the restart limit.
- **Timeline.** One line per record: seq, time since that service started, severity, type, source, process, and detail with the rule. Routine records are hidden unless `a` is pressed; the footer counts them. Routine means:
  - INFO allowed abilities, process starts and ends, attaches and canary ticks;
  - LOW record-cap counts.
- **Alerts.** HIGH records with a rule, HIGH responses, and anything CRITICAL.

Rules the code keeps:

- The model takes only records the verifier accepted, in order. The screen is drawn from the model alone. Both are tested without a terminal.
- Text from the car is escaped (`\xHH` for anything that is not printable ASCII, and for `\`). A log from a compromised car cannot send control sequences to the terminal.
- The log is opened without following symlinks. A path that later names another file is `the log file was replaced`, a fault.
- The status line is only display. It never changes what the log says, and a line that does not parse is shown as such.
