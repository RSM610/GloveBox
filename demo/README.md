# demo/ — the end-to-end demo

Two scripts tell the Glovebox story on the QEMU guests. Each command they run is printed, each claim is checked, and the evidence is saved.

| File | What it is |
|---|---|
| `baseline.sh` | A simulated typical head unit on the open guest (`vm/`). It stores two drivers' history and contacts in plain files, does a "factory reset" (`rm -rf`) and then carves the disk image. The markers are still there. |
| `demo.sh` | The Glovebox run on the secure test guest (`vm-policy/`). It runs the baseline first (unless `--no-baseline`), then every chapter below. |
| `lib.sh` | Shared helpers (sourced): chapters, pauses, `car`/`host` runners, PASS/FAIL checks, the transcript, and guest start and stop. |
| `car-env.sh` | Copied to the car as `/data/gb/car-env.sh`. It provides wrappers that run the apps under their types and UIDs (`nav`, `phone`, `ui`, `untrusted`), plus `signin` (login with retry) and `services` (wait for boot). |
| `markers.lst` | The marker strings gbcarve looks for (`GBDEMO-…`). |

## Running it

Build the host tools first (`make -f host.mk`), then source the QNX SDP environment. Run from the folder that holds the guests:

```sh
GloveBox/demo/demo.sh vm-policy vm results          # presenter: Enter moves on
GloveBox/demo/demo.sh -y vm-policy vm results       # unattended evidence run
```

- Only one guest can run at a time, because they share ssh port 2222. The scripts start and stop the guests themselves.
- `demo.sh` provisions the car again at the start, so the car gets new disks, identity, keys and audit log.
- While it runs, it prints a `console.sh` command. Run that in a second terminal to watch the car live in gbconsole.
- `GB_DEMO_PACE=N` sets the seconds between steps with `-y` (default 2).

Exit status:

- 0: every check held
- 1: a check failed (see `checks.txt`)
- 2: usage or setup error

## Chapters

| Chapter | What happens | What is checked |
|---|---|---|
| Baseline | A plain head unit is factory reset, then its disk is carved | Every marker is found (`baseline/gbcarve-headunit.txt`) |
| A new car | `gb-provision.sh`, reboot, the services come up | No `/dev/secpolgenerate` (policy enforced); feed and key ready |
| S1 | Two drivers enrol and store data; each sees only their own | Logins, puts, lists; B cannot read A's record; a wrong PIN is refused |
| S2 | A lost phone: recovery code, replacement phone, then a forensic copy of the parked car | Old share refused; the vault and system disk carve to NONE; the keystore disk does hold the device secret and wrapped keys, which is what a handover must destroy |
| S3 | A malicious app tries contacts, a fake vault attach, a raw disk read and an exec | Every attempt is refused, and the app is killed (exit 137) |
| S4 | Crashes: a downloaded app (the control), the same app under the nav app's identity, then keyd with driver A logged in | The downloaded app's core is written; the nav app's identity and keyd leave no core (dumper is refused); SLM restarts keyd; the system disk has no markers or keys |
| S5 | A kernel trace grab | Refused |
| S6 | An event flood against a monitor with few buffers | The flooder is killed; the drop gap is in the log |
| Monitor canary | canaryd is killed | A canary miss is logged; SLM restarts canaryd |
| Handover | Driver B is removed, then the car is sold | Erase certificates; after reboot the disks carve to NONE for markers and old keys; the new owner starts empty |
| S8 | The signed audit log is copied off and checked, then tampered with | gbverify OK, expected events counted, no markers in the log; a flipped byte is caught |

## Evidence (`<evidence folder>/`)

- `checks.txt`: one PASS/FAIL line per check
- `transcript.txt`: the whole run, without colour
- `gbcarve-*.txt`: each carve, and `baseline/` holds the baseline's carves
- `gbverify-*.txt`, `audit.log`, `audit-records.txt`: the audit log checks
- `frames/`: gbconsole snapshots at each chapter
- `*.img` and `sha256.txt`: the disk copies that were carved
- `console.sh`: the gbconsole command for this run's key

The secrets in `demo.sh` (PINs, fob and phone shares) are demo values. The test image's keyd debug export (`export.list`) exists only in the test build. It is used only to search the disk copies for those exact keys: before the handover they are on the keystore disk, and after it they are on no disk.
