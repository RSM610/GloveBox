# Evidence

`demo-run/` is the output of one unattended run of `demo/demo.sh -y` (Dec 14, 2026) on the QEMU test image: **89 of 89 checks passed**. See `demo/README.md` for what each chapter does.

| File | What it shows |
|---|---|
| `checks.txt` | One PASS/FAIL line per check, in run order |
| `transcript.txt` | Every command the demo ran on the car (`car#`) and on the host (`host$`), with its output |
| `baseline/` | The plain head unit: its checks, transcript, and the carve of its disk after the factory reset (all four markers of the two drivers found, 10 matches in all) |
| `gbcarve-s2-*.txt` | The parked car's disks searched for the drivers' data (vault, system disk), for keyd's keys (keystore, vault, system disk), and the vault's nonzero blocks (`-nonzero`: the disk is not blank — these blocks are the encryption domain, ciphertext and filesystem metadata, with none of the markers that plaintext records would carry) |
| `gbcarve-s4-*.txt` | The system disk searched after the crashes, for driver data and keyd's keys; `-control` is the positive control, the downloaded app's memory found in its core |
| `gbcarve-after-*.txt` | The disks searched again after the handover erase, for the drivers' data and for the old keys (`-keys-text`: the old keys as hex text, on the system disk) |
| `audit.log` | The car's signed audit log, copied off at the end (19,846 records) |
| `audit-records.txt` | The same log decoded by `gbverify -v` |
| `gbverify-audit.txt`, `gbverify-tampered.txt` | The log verified, then a copy with one byte changed, caught |
| `frames/` | gbconsole's view at the end of each chapter, as plain text. They are drawn from the live feed, so the last frame, taken after `audit.log` was copied off, counts a few more records than `audit.log` |
| `sha256-*.txt` | Hashes of the disk copies that were searched (the system disk is carved in place, not copied, so it has no hash here) |

## The release image and the target unit tests

`release-image/` is one run of `demo/release-check.sh -y` (Dec 14, 2026) on the release image, run with the evidence folder named `rel-dec14i` (CODELAB.md uses `release-results`): **25 of 25 checks passed**. It has `checks.txt`, `transcript.txt`, `gbverify.txt` (the log verified unpinned: the root shell cannot ask for the audit key on this image) and `audit-records.txt` (the decoded log; the raw log is left out).

`qnx-unit-tests.txt` is `policy/learn-tests.sh` on the secure test image: the 14 target unit suites run as `test_t`, 363 tests, 0 failures.

`spoof-probe.txt` is the test-only `spoofprobe` client (`apps/spoofprobe`) run on the live secure test image: five forged or impersonating audit messages, each refused at the layer that owns it (secpol connect, the gbrm role gate, and the gbrm field/source, report-type and sealed-field gates), plus a control showing the same channel accepts an allowed caller's `AUDIT_KEY_INFO`. That control shows the channel works and that the connect refusal is about the caller's type; that a well-formed keyd or vaultd report is accepted is shown by the unit tests, not in this file. The same checks are covered off-target by `tests/unit/gbrm/test_acl.c` and `tests/unit/gbproto/test_codec.c`.

## Check the audit log yourself

This needs no QNX: only gcc or clang, make and the OpenSSL 3 headers.

```sh
make -f host.mk tools
build/host-cc-none/host/gbverify/gbverify \
    -f fde0674a64ca33c1e122829b6e1e34eb09096b51d6a9f0cfaa84b8ef778067c7 evidence/demo-run/audit.log
```

It prints `OK 19846 records, seq 1 to 19846, key fde0…`. The fingerprint is the one the car reported (`gbctl audit-key`) at the start of the run. Change any byte of the file and gbverify names the first bad record. Records cut off the end of a copy are caught only against auditd's anchor file (`-a`) or a state file from an earlier check (`-s`); the anchor was not saved with this run.

## What was left out, and what was changed

- **Left out:** the disk images (about 600 MB), the gbconsole feed folder, the tampered log copy (the demo changes byte 40000 of a copy of `audit.log`), keyd's test-build key lists (the car's keys), the S4 control's marker list, the release run's empty `service-denials.txt`, `build-info.txt` (it names the previous commit with uncommitted changes: the runs were made from the working tree that became the next commit, before it was committed), and a launcher script with paths for one machine.
- **Changed:** in the text files, the absolute path of the folder the run was made from is replaced with `<work>`. Paths relative to it, such as `<evidence folder>/s2-parked/vault.img`, are left as they were; the evidence folder had a different name in each run. Nothing else was edited. `audit.log` is byte for byte what the car wrote.
