# Evidence

`demo-run/` is the output of one unattended run of `demo/demo.sh -y` (Dec 11, 2026) on the QEMU test image: **58 of 58 checks passed**. See `demo/README.md` for what each chapter does.

| File | What it shows |
|---|---|
| `checks.txt` | One PASS/FAIL line per check, in run order |
| `transcript.txt` | Every command the demo ran on the car (`car#`) and on the host (`host$`), with its output |
| `baseline/` | The plain head unit: its checks, transcript, and the carve of its disk after the factory reset (10 markers found) |
| `gbcarve-s2-*.txt` | The parked car's disks searched for the drivers' data (vault, system disk) and for keyd's keys (keystore) |
| `gbcarve-s4-*.txt` | The system disk searched after the crashes, for driver data and keyd's keys |
| `gbcarve-after-*.txt` | The disks searched again after the handover erase |
| `audit.log` | The car's signed audit log, copied off at the end (12,107 records) |
| `audit-records.txt` | The same log decoded by `gbverify -v` |
| `gbverify-audit.txt`, `gbverify-tampered.txt` | The log verified, then a copy with one byte changed, caught |
| `frames/` | gbconsole's view at the end of each chapter, as plain text |
| `sha256-*.txt` | Hashes of the disk copies that were searched |

## Check the audit log yourself

This needs no QNX: only gcc or clang, make and the OpenSSL 3 headers.

```sh
make -f host.mk tools
build/host-cc-none/host/gbverify/gbverify \
    -f d062d1afc6e4474390234abe15c61c72319c326d51905ec5a4256e3dbbc0e6d7 evidence/demo-run/audit.log
```

It prints `OK 12107 records, seq 1 to 12107, key d062…`. The fingerprint is the one the car reported (`gbctl audit-key`) at the start of the run. Change any byte of the file and gbverify names the first bad record.

## What was left out, and what was changed

- **Left out:** the disk images (about 530 MB), the gbconsole feed folder, the tampered log copy (the demo changes byte 40000 of a copy of `audit.log`), keyd's test-build key list (the car's keys), and a launcher script with paths for one machine.
- **Changed:** in the text files, the absolute path of the folder the run was made from is replaced with `<work>`. Nothing else was edited. `audit.log` is byte for byte what the car wrote.
