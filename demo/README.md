# demo/ — the end-to-end demo

Two scripts tell the Glovebox story on the QEMU guests. Each command they run is printed, each claim is a PASS/FAIL check, and the evidence is saved.

| File | What it is |
|---|---|
| `baseline.sh` | A simulated typical head unit on the plain guest (`vm-plain/` in CODELAB.md). It stores two drivers' history and contacts in plain files, does a "factory reset" (`rm -rf`) and then carves the disk image. The markers are still there. |
| `demo.sh` | The Glovebox run on the test guest (`vm-test/`). It runs the baseline first (unless `--no-baseline`), then every chapter below. |
| `release-check.sh` | Boots the release image (`vm-release/`) on blank Glovebox disks, checks that it fails closed, provisions it, and checks what a release image must and must not allow. Its disks are blanked first. |
| `lib.sh` | Shared helpers (sourced): chapters, pauses, `car`/`host` runners, PASS/FAIL checks, the transcript, and guest start and stop. |
| `car-env.sh` | Copied to the car as `/data/gb/car-env.sh`. It provides wrappers that run the apps under their types and UIDs (`nav`, `phone`, `ui`, `untrusted`), plus `signin` (login with retry) and `services` (wait for boot). |
| `markers.lst` | The marker strings gbcarve looks for (`GBDEMO-…`). |

## Running it

[CODELAB.md](../CODELAB.md) builds both guests step by step. Build the host tools first (`make -f host.mk tools`): the scripts stop with status 2 if gbcarve, gbverify or gbconsole is missing. Then source the QNX SDP environment and run from the folder that holds the guests:

```sh
GloveBox/demo/demo.sh vm-test vm-plain results          # presenter: Enter moves on
GloveBox/demo/demo.sh -y vm-test vm-plain results       # unattended evidence run (about 6 minutes)
```

- Only one guest can run at a time, because they share ssh port 2222. The scripts start the guest they need. The baseline stops the plain guest when it ends; `demo.sh` leaves the Glovebox guest running at the end, so you can look around on it. Stop it with `kill $(cat vm-test/output/qemu.pid)`.
- `demo.sh` provisions the car again at the start, so the car gets new disks, identity, keys and audit log.
- While it runs, it prints a `console.sh` command. Run that in a second terminal to watch the car live in gbconsole.
- `GB_DEMO_PACE=N` sets the seconds between steps with `-y` (default 2).

Exit status:

- 0: every check held
- 1: a check failed (see `checks.txt`)
- 2: usage or setup error (for example, a missing host tool)

## Chapters

| Chapter | What happens | What is checked |
|---|---|---|
| Baseline | A plain head unit is factory reset, then its disk is carved | Both drivers' history and contacts are found: all four driver markers (`baseline/gbcarve-headunit.txt`) |
| A new car | `gb-provision.sh`, reboot, the services come up | No `/dev/secpolgenerate` (policy enforced); the car reports its audit key (`gbctl audit-key`) and the live feed has the same one |
| S1 | Two drivers enrol and store data | Logins; both apps' writes; B cannot read A's record; later, A's list holds none of B's; a wrong PIN is refused (keyd's `ecrypto`) |
| S2 | A lost phone: recovery code, replacement phone, then a forensic copy of the parked car | Old share refused (keyd's `ecrypto`); the vault disk holds written (non-zero) blocks, yet no markers; no markers on the system disk; keyd's stored secrets (the device secret and every wrapped key) are on the keystore disk and on no other disk |
| S3 | A dropped program (a script), then a malicious app: contacts, a fake vault attach, an unlock, a raw disk read | The program is refused and never runs (the app has no channel to the disk driver, so its shell cannot read `/data`); every app attempt is refused, and sentryd kills the app after the refused contacts read (R04, exit 137); the unlock never reaches vaultd (the app has no channel to the admin port). sentryd does not see the fake attach or the dropped program (R03 and R07: `JUDGE.md`, "Limits") |
| S4 | Crashes: a downloaded app (the control), the same app under the nav app's identity, then keyd with driver A logged in | The downloaded app's core is written; the nav app's identity and keyd leave no core (dumper is refused); SLM restarts keyd; the system disk has no markers and none of keyd's stored secrets (the plaintext keys exist only in memory) |
| S5 | A kernel trace grab | Refused; the vaults are locked afterwards (L4); a fresh login opens A's vault again |
| S6 | sentryd stopped; then restarted with two trace buffers; an app making refused requests | With sentryd stopped the vaults are locked (vaultd's heartbeat watchdog); the two-buffer sentryd reports lost events; the app is killed for the burst of refusals (R10); A logs in again |
| Monitor canary | canaryd is killed | The vaults are locked; SLM restarts canaryd; A logs in again |
| Handover | Driver B is removed, then the car is sold | Erase certificates; after the reboot every disk carves to NONE for markers and old keys; the new owner starts empty |
| S7 | A downloaded app and a compromised keyd try to forge the audit log (`spoofprobe`) | The app cannot open the audit device (secpol); keyd cannot append a record, claim another service's source, fake an auditd-only erase event, or forge the record seal. Each is refused before it reaches the log |
| S8 | The signed audit log is copied off and checked, then tampered with | gbverify OK; the expected events are counted, including sentryd's lockdown orders for the trace grab (R02) and the drop gap (R12) and vaultd taking the trace-grab and canary lockdowns; no markers in the log; a flipped byte is caught |

S6's lost events come from the two-buffer setting itself, not from the app: with so few buffers, sentryd cannot keep up even with the car's normal activity. vaultd is already locked when sentryd orders the R12 lockdown (it locked when sentryd stopped), so vaultd logs no second LOCKDOWN for it.

## Evidence (`<evidence folder>/`)

- `checks.txt`: one PASS/FAIL line per check
- `transcript.txt`: the whole run, without colour
- `gbcarve-*.txt`: each carve (`gbcarve-s2-vault-nonzero.txt` is the vault disk's non-zero block report), and `baseline/` holds the baseline's carves
- `gbverify-*.txt`, `audit.log`, `audit-records.txt`: the audit log checks
- `frames/`: gbconsole snapshots at each chapter
- `s2-parked/`, `after-handover/`: the disk copies that were carved, each with a `sha256.txt` (kept in `evidence/` as `sha256-s2-parked.txt` and `sha256-after-handover.txt`). The system disk is carved in place: `<guest>/output/disk-qemu`, the raw disk that QEMU's `disk-qemu.vmdk` points at, so it is the disk the guest writes — carved in place, it is not copied and so not hashed
- `keyd-secrets.lst`: keyd's test-build key list, as searched (merged on the host: on the car it is in RAM and starts again at each boot); `keyd-secrets-before.lst`, the same before S2's phone replacement; `keyd-secrets-text.lst`, the keys as hex text, for the handover's last search
- `control.lst`: the S4 positive control's marker (`GBDEMO-APPMEM`)
- `build-info.txt`: the commit, whether the tree was clean, the hashes of the boot image, the target binaries and the host tools, and each target binary's hardening as `readelf` shows it
- `console.sh`: the gbconsole command for this run's key

The secrets in `demo.sh` (PINs, fob and phone shares) are demo values. The test image's keyd debug export (`/dev/shmem/gb-keyd-export.list`, in RAM, so it is never on a disk that is carved) exists only in the test build. It is used only to search the disk copies for those exact keys: before the handover they are on the keystore disk, and after it they are on no disk, neither as bytes nor as hex text.

keyd's list only grows, so it keeps keys that keyd has since replaced on the disk. In S2 the carve of the keystore finds every listed key but one: driver A's first phone wrapper, which replace-phone overwrote. That one is on no disk.
