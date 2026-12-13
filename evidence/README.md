# Evidence

`demo-run/` is the output of one unattended run of `demo/demo.sh -y` (Dec 13, 2026) on the QEMU test image: **74 of 74 checks passed**. See `demo/README.md` for what each chapter does.

| File | What it shows |
|---|---|
| `checks.txt` | One PASS/FAIL line per check, in run order |
| `transcript.txt` | Every command the demo ran on the car (`car#`) and on the host (`host$`), with its output |
| `baseline/` | The plain head unit: its checks, transcript, and the carve of its disk after the factory reset (10 markers found) |
| `gbcarve-s2-*.txt` | The parked car's disks searched for the drivers' data (vault, system disk), for keyd's keys (keystore, vault, system disk), and the vault's nonzero blocks (`-nonzero`: the disk is not blank — these blocks are the encryption domain, ciphertext and filesystem metadata, with none of the markers that plaintext records would carry) |
| `gbcarve-s4-*.txt` | The system disk searched after the crashes, for driver data and keyd's keys |
| `gbcarve-after-*.txt` | The disks searched again after the handover erase, for the drivers' data and for the old keys |
| `audit.log` | The car's signed audit log, copied off at the end (13,062 records) |
| `audit-records.txt` | The same log decoded by `gbverify -v` |
| `gbverify-audit.txt`, `gbverify-tampered.txt` | The log verified, then a copy with one byte changed, caught |
| `frames/` | gbconsole's view at the end of each chapter, as plain text. They are drawn from the live feed, so the last frame, taken after `audit.log` was copied off, counts a few more records than `audit.log` |
| `sha256-*.txt` | Hashes of the disk copies that were searched (the system disk is carved in place, not copied, so it has no hash here) |

## The release image and the target unit tests

`release-image/` is one run of `demo/release-check.sh -y` (Dec 13, 2026) on the release image: **19 of 19 checks passed**. It has `checks.txt`, `transcript.txt`, `gbverify.txt` (the log verified unpinned: the root shell cannot ask for the audit key on this image) and `audit-records.txt` (the decoded log; the raw log is left out).

`qnx-unit-tests.txt` is `policy/learn-tests.sh` on the secure test image: the 14 target unit suites run as `test_t`, 355 tests, 0 failures.

## Check the audit log yourself

This needs no QNX: only gcc or clang, make and the OpenSSL 3 headers.

```sh
make -f host.mk tools
build/host-cc-none/host/gbverify/gbverify \
    -f dca4a98342855dda4dde1862ffcef73764903a92de8dd5370a10c375ea1f0787 evidence/demo-run/audit.log
```

It prints `OK 13062 records, seq 1 to 13062, key dca4…`. The fingerprint is the one the car reported (`gbctl audit-key`) at the start of the run. Change any byte of the file and gbverify names the first bad record. Records cut off the end of a copy are caught only against auditd's anchor file (`-a`) or a state file from an earlier check (`-s`); the anchor was not saved with this run.

## What was left out, and what was changed

- **Left out:** the disk images (about 530 MB), the gbconsole feed folder, the tampered log copy (the demo changes byte 40000 of a copy of `audit.log`), keyd's test-build key list (the car's keys), and a launcher script with paths for one machine.
- **Changed:** in the text files, the absolute path of the folder the run was made from is replaced with `<work>`. Paths relative to it, such as `results/s2-parked/vault.img` (the run's evidence folder), are left as they were. Nothing else was edited. `audit.log` is byte for byte what the car wrote.
