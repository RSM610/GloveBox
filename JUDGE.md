# Glovebox: a guide for judges

**Glovebox gives every driver of a QNX 8.0 head unit their own encrypted vault. The vaults are erased when the car is sold, with a signed certificate for each in the audit log, and a monitor locks every vault when it sees an attack or loses sight of the system.**

QNX Global Hackathon 2026, Automotive & Mobility. Built on QNX SDP 8.0 (QNX Everywhere non-commercial licence). Licence: Apache-2.0.

## The problem, in one result

A typical head unit keeps each driver's navigation history, contacts and paired phones in ordinary files. A "factory reset" deletes the files, but not the data.

`demo/baseline.sh` shows this on a plain QNX guest. It stores two drivers' data, factory resets the unit, and searches the disk image. **All 10 navigation and contact records it searches for are still there** ([evidence/demo-run/baseline/gbcarve-headunit.txt](evidence/demo-run/baseline/gbcarve-headunit.txt)).

The same search on a Glovebox car finds **nothing**: not while it is parked, not after a crash, and not after a handover ([evidence/](evidence/README.md)).

## What Glovebox is

Five services, each started by SLM under its own security type and its own non-root user, and confined by a secure QNX security policy:

| Service | Job |
|---|---|
| **vaultd** | One vault per driver. Each vault is its own Power-Safe encryption domain, record names are keyed hashes and values are sealed. Only the driver at the wheel is unlocked, and only while the monitor's heartbeat is fresh (a stale heartbeat locks every vault; a merely degraded "suspect" one does not block logins). |
| **keyd** | The keystore. A driver logs in with a PIN and a share held on their phone, plus the car's key fob ID when there is one. The keystore's device secret is mixed in as a salt, and a handover replaces it. A recovery code replaces a lost phone. Wrong PINs are counted and lock the driver out. |
| **auditd** | A signed (Ed25519), hash-chained security log. `gbverify` checks a copy off the car: with the audit key's fingerprint (`-f`) it catches any changed, inserted, removed or reordered record. A log cut short at the end is caught only against auditd's anchor file (`-a`) or a state file from an earlier check (`-s`). |
| **sentryd** | The monitor, built on libsecpolev. It watches the kernel's security events against 13 rules (R01–R14; R08, a crash rule for a Glovebox dump handler, was dropped with that handler) and responds in levels: log (L0), alert (L1), pause the app (L2), kill the app (L3), lock every vault (L4). |
| **canaryd** | A heartbeat that proves the monitor still sees events. If the canary goes quiet, sentryd assumes it is blind and locks the vaults. |

At boot, **gbmaint** runs before any of them. After a handover it overwrites both Glovebox disks, and each erased vault gets a signed erase certificate in the audit log.

Host tools (Linux, no QNX needed): **gbverify** checks a copy of the audit log, **gbcarve** searches a disk image the way a forensic examiner would, and **gbconsole** is a live terminal console over the verified log.

## What the demo proves

`demo/demo.sh` runs the whole story on the QEMU test image. What each chapter claims is a scripted PASS/FAIL check, and the evidence is saved. In the run in [evidence/demo-run/](evidence/demo-run/checks.txt), **89 of 89 checks passed**.

| Chapter | What happens | Shown by |
|---|---|---|
| Baseline | A plain head unit leaks both drivers' data after a factory reset | `baseline/` |
| A new car | Provisioning, then all five services start under their types; the policy-learning tool is absent | `checks.txt` |
| S1 Two drivers | Each driver sees only their own data (checked both ways); a wrong PIN is refused | `transcript.txt` |
| S2 Lost phone, parked car | Recovery code, new phone, old phone refused. The filesystem reports each driver's folder as its own encryption domain, both locked with the car off. The vault disk holds written blocks, yet the parked car's vault and system disks hold no driver data and none of keyd's stored secrets (the device secret and every wrapped key); those are on the keystore disk | `gbcarve-s2-*.txt` |
| S3 Malicious app | A dropped program does not run (the app cannot read `/data`); the app's contacts read, fake vault, unlock and raw disk read are refused, and sentryd kills it after the refused contacts read (R04); the unlock never reaches vaultd (the app may not even connect to its channel). See "Limits" for what sentryd does not see | `transcript.txt` |
| S4 Crashes | A downloaded app's crash is core-dumped, and the carve finds its memory on the system disk (the control); the nav app's identity and keyd leave no core; no driver data and none of keyd's stored secrets reach the disk. The plaintext keys exist only in memory, and only the stored secrets and the driver data are searched for | `gbcarve-s4-*.txt` |
| S5 Trace grab | Taking the kernel trace is refused and sentryd locks every vault (L4); a fresh login opens the driver's vault again | `transcript.txt` |
| S6 Monitor stopped, then losing events | With sentryd stopped, vaultd locks every vault by itself. A sentryd given too few trace buffers loses events, reports the drop gap (R12) and orders a lockdown. An app making refused requests is killed for the burst (R10) | `transcript.txt`, `audit-records.txt` |
| Canary killed | sentryd notices the silence and the vaults lock; SLM restarts canaryd | `transcript.txt`, `audit-records.txt` |
| Handover | Erase certificates, a boot-time erase, then no driver data and none of the old keys on any disk; the new owner starts empty | `gbcarve-after-*.txt` |
| S7 Forging another's records | A downloaded app cannot even open the audit device; a compromised keyd cannot append a record, claim another service's source, fake an auditd-only event, or forge the record seal. The caller's type comes from the kernel, not the message | `transcript.txt`, `spoof-probe.txt` |
| S8 Audit log | The log verifies against the key the car reported (`gbctl audit-key`, in the transcript); every lockdown above is in it; a one-byte change is caught | `gbverify-*.txt` |

## Check it yourself

**Without QNX (about 2 minutes).** You need Linux with gcc or clang, make and the OpenSSL 3 headers.

```sh
make -f host.mk test        # every unit test, warnings as errors
make -f host.mk tools       # gbverify, gbcarve, gbconsole
build/host-cc-none/host/gbverify/gbverify \
    -f fde0674a64ca33c1e122829b6e1e34eb09096b51d6a9f0cfaa84b8ef778067c7 evidence/demo-run/audit.log
```

The last command verifies the demo car's audit log, all 19,846 records. To see the same log in the console, run gbconsole with the same `-f` fingerprint:

```sh
build/host-cc-none/host/gbconsole/gbconsole \
    -f fde0674a64ca33c1e122829b6e1e34eb09096b51d6a9f0cfaa84b8ef778067c7 evidence/demo-run/audit.log
```

**The full demo (QNX SDP 8.0 needed).** No prebuilt image is published. [CODELAB.md](CODELAB.md) builds both guests step by step; then run (about 6 minutes unattended):

```sh
GloveBox/demo/demo.sh -y <test image folder> <plain guest folder> <evidence folder>
```

Leave out `-y` to step through it with Enter. `demo/README.md` has the details.

**Quality gates, from the repository:**

- Host unit tests under gcc (warnings as errors) and clang with AddressSanitizer and UBSan.
- Line coverage of about 94% of the portable code (gate 80%; 93.97% with Fedora 44's gcc, and the figure moves a little with the compiler). The entry points and QNX-only files (`*_main.c`, `main.c`, `*_qnx.c`, about 3,700 of 16,000 lines) are not in it. The QNX ones are exercised by the demo on QNX; the host tools' `main.c` files are run by the demo on the host.
- QNX binaries built with warnings as errors, `_FORTIFY_SOURCE=2`, the stack protector, PIE, and full RELRO (`-z relro -z now`), set in each `.mk` file. Each run's `build-info.txt` reads them back from every binary with `readelf`.
- libFuzzer targets for the wire codec, the access checks, the audit log format and the crypto layer.
- A trace check that every required test ID has a passing test.
- 14 of the 18 unit-test suites also run on the QNX target, under the secure test policy (`policy/learn-tests.sh`; the other 4 are the host tools and gbsvc, which is linked into the QNX services but has host tests only). The last run, 363 tests and 0 failures, is in `evidence/qnx-unit-tests.txt`.

## Test image and release image

The demo runs on a **test image**. Two things make it a test image, and both exist only so the story can be shown and checked:

- The root shell may start programs under any Glovebox type (the services', the UI's and the apps') and as the services' and the apps' users (`on -T … -u …`). The script uses this to drive logins and attacks over ssh, to restart sentryd with a test option in S6, and in S7 to run the spoofprobe attack client as keyd (`keyd_t`, UID 112).
- keyd writes its keys to a debug list, so gbcarve can show the keys on the keystore disk before a handover and gone after it. This code is compiled only into test builds.

The **release image** has neither. Its keyd contains no export code, it has no attack apps and no policy-learning tool, its policy has no test type, and neither qconn nor the crash dumper is started (the qconn binary is in the image, but started by hand as root it does not stay up). On both images procnto keeps a thread without the priority ability below 20, so no app can run above sentryd's threads (20 to 40). `/data` is mounted `noexec`, so no binary dropped there runs, whoever starts it. [CODELAB.md](CODELAB.md) Part 6 builds it, and `demo/release-check.sh` checks it: **25 of 25 checks passed** (`evidence/release-image/`; notes in `image/README.md`, "Release build"). On it, the root shell cannot act as the UI or an app. That is why the scenarios are not driven on it, and why the forensic results (S2, S4, the handover) are shown on the test image only.

## Limits, stated plainly

- **Tested on QEMU x86_64 only**, not on car hardware. The aarch64 build is configured but was not run.
- **Stand-ins:** `gbctl` stands in for the driver's UI. The key fob and the phone share are typed values, not real radio or Bluetooth exchanges.
- **The policy** was learned with QNX's `secpolgenerate`, then reviewed by hand (`policy/README.md` lists every rule removed or added).
- **Crash dumps:** on the test image, QNX's dumper may write a core file for downloaded apps (UID 123). It may not read the apps that get driver data, or the Glovebox services. The release image does not start the dumper.
- **What stops a dropped program.** On the release image, `noexec` on `/data`. Pathtrust alone does not stop an app: on the test image, where `/data` keeps exec for the unit tests, the app's shell cannot read `/data` at all (it has no channel to the disk driver), but an app that starts a dropped binary itself with `posix_spawn` runs it. On the release image a root shell can still run a script by naming its interpreter (`sh /data/x`), or remount `/data` with exec; root keeps its mount rights.
- **R03 and R07 do not fire on QNX.** They are unit-tested only. The attacks they look for are refused in S3, but sentryd never sees them as path or exec refusals. An app's fake-vault attach is refused for the `pathspace` ability, and libsecpolev reports it only as an ability denial, with no path: R01 logs it as MEDIUM `ability pathspace denied` (seen with `secpolmonitor` on Dec 12), and the path rule R03 (HIGH, L3) is never reached. In the demo runs that record does not survive the rate cap (next item): the saved log has no `pathspace` line (`grep -c pathspace evidence/demo-run/audit-records.txt` prints 0). The kernel emitted no `untrusted_exec` denial in any test.
- **An attacker's MEDIUM refusals can be rate-capped.** sentryd keeps at most ten MEDIUM-or-lower records a second per source; past that it writes one "N records suppressed" line (`svc/sentryd/README.md`). In the saved S3 run most of malapp's MEDIUM-or-lower records (its refused attach, connects and raw-disk read) were folded into two such lines (10 and 12 records); two of its refused connects were kept (`ability channel_connect denied`, under the name `proc/boot/malapp`). Only the R04 vault denial and the L3 kill name it `malapp`. To see them, take the pid from `grep 'proc="malapp".*L3 kill' evidence/demo-run/audit-records.txt` and grep for `pid=<that pid>` (with a space after it), leaving out the INFO lines. The connect refusal behind `gbctl`-as-root's `eperm` can be folded the same way. The kept record of the kill (R04) and every higher-severity event are never capped.
- **The forensic carves' positive controls.** The searches that must find nothing (S2, S4, the handover) are paired with searches that must find something: on the system disk, S4's downloadable app's core holds `GBDEMO-APPMEM` and the carve finds it; on the keystore disk, S2 finds every key keyd holds; on a plain head unit, the baseline finds all four driver markers. `GBDEMO-APPMEM` is left out of `markers.lst`, so it never counts as driver data.
- **Scenario numbering:** the canary chapter has no scenario number of its own.
- **A compromised keyd or vaultd can still lie in its own name.** S7 shows it cannot claim another source, write an auditd-only event or forge the seal. It can still write, as itself, any of the events it normally reports (enrolments, logins, lockdowns and the rest, `lib/gbrm`) with details it makes up: auditd checks who sends a record and which types that sender may send, not that the event happened.
- **One refused trace request locks every vault.** Any app that asks for the kernel trace triggers L4 (S5), and relaunching the app does it again, so a downloaded app can keep logging the drivers out. Quarantining the app after the first time (SR-18) is not built.
- **The handover keeps the old owner's history in the audit log.** It erases the drivers' data and keys, but the log is append-only and continues: the previous owner's enrolments, logins and lockdowns stay in it, with times and the role and method (owner or driver, PIN or phone), and no names or driver data.
- **Records are capped per process, not per type.** sentryd's rate cap folds a process's MEDIUM-or-lower records only, and counts each process on its own. A process that is refused thousands of times still gets a HIGH record for each R10 alert, and a loop that keeps starting new processes gets past the cap; every record is written through to disk, so such a burst slows sentryd. A cap per type is not built.
- **A keyd that cannot start stays down.** If keyd cannot finish starting (for example a handover it cannot resume), it exits and SLM restarts it until SLM's limit. Every vault is locked before that point, so nothing opens, and sentryd raises `RESTART_LIMIT` (L4), but until someone repairs the car nobody can log in.
- **An app's use of `untrusted_exec` is only logged.** On the test image an app started from the root shell (`on -T untrusted_app_t`) spawned a dropped binary, and sentryd logged `ability untrusted_exec used` for `untrusted_app_t` at INFO: R07 fires only on a refusal. The policy grants that type no `untrusted_exec`; on the release image `noexec` on `/data` stops the binary instead.
- **Root components.** `gbmaint` (the boot-time erase) and `gb-mount.sh` run as root, under their own type (`gbmaint_t`) and SLM's (`slm_t`): they format, erase and mount the Glovebox partitions.
- **sentryd's kill right is not limited by target in the policy.** `sentryd_t` holds `signal:9,23,25` for every process; secpol cannot restrict it by the target's type. sentryd's code acts only on app types (`svc/sentryd/sentryd_core.c`), so a compromised sentryd could stop any process.
- **The release image starts no UI or apps.** No type in its policy may start `ui_t`, `navapp_t` or `phonesync_t`, so it cannot enrol a driver; a product would add its HMI launcher with that right. This is why the scenarios run on the test image only.
- **Root on the car can read the audit key, the disks and the services' files.** The policy keeps root out of every Glovebox type and channel: root cannot act as a service, the UI or an app, and cannot open `/dev/audit`, `/dev/keyd` or `/dev/vault/*`. It does not keep root out of files. Root's shell must reach the disk driver to work at all, and file permissions do not stop root. So root can:
  - read the audit log's signing key (`/data/glovebox/audit/key`) and sign records of its own;
  - read and write the raw partitions: the keystore is sealed and the vault encrypted, so no driver data can be read, but both can be destroyed;
  - read the services' private folders.

  Against anyone but root on that car, the signature proves the car wrote a record. Against root, the log holds only up to the last record a host has checked. gbverify with that host's state file (`-s`) or a copy of auditd's anchor (`-a`) fails a log whose earlier records were rewritten (`BAD_CHAIN`) or cut off (`ENDS_EARLY`). Records added after that point can be forged. No TPM, TEE or secure boot is used; a hardware key store would close this. The release image keeps a root ssh login so that `release-check.sh` can run; a production head unit would have none.
- **The erase overwrites the partitions as the OS sees them.** It was shown on QEMU's raw disk files. On eMMC or UFS flash the controller remaps blocks, so old data can survive in blocks the OS cannot address; a production car would also need the device's own secure erase.

## Where to read more

| | |
|---|---|
| `ARCHITECTURE.md` | How it fits together: diagrams of the services, the keys, a login, the monitor and the handover |
| `CODELAB.md` | Step by step: build, test, build both guests, run the demo, build and check the release image |
| `SBOM.md` | What it is made of and links against, with licences |
| `README.md` | Building, the source layout, the rules the code follows |
| `demo/README.md` | The demo and baseline scripts, chapter by chapter |
| `evidence/README.md` | The saved run and how to check it |
| `image/README.md` | How the image starts Glovebox, its hardening, the release build |
| `policy/README.md` | The security policy and its review |
| `svc/*/README.md`, `host/*/README.md`, `apps/README.md` | Each service, tool and app |
