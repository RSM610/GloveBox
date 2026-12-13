# Glovebox: a guide for judges

**Glovebox gives every driver of a QNX 8.0 head unit their own encrypted vault. The vaults are erased provably when the car is sold, and a monitor locks every vault when it sees an attack or loses sight of the system.**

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

`demo/demo.sh` runs the whole story on the QEMU test image. What each chapter claims is a scripted PASS/FAIL check, and the evidence is saved. In the run in [evidence/demo-run/](evidence/demo-run/checks.txt), **84 of 84 checks passed**.

| Chapter | What happens | Shown by |
|---|---|---|
| Baseline | A plain head unit leaks both drivers' data after a factory reset | `baseline/` |
| A new car | Provisioning, then all five services start under their types; the policy-learning tool is absent | `checks.txt` |
| S1 Two drivers | Each driver sees only their own data (checked both ways); a wrong PIN is refused | `transcript.txt` |
| S2 Lost phone, parked car | Recovery code, new phone, old phone refused. The vault disk holds written blocks, yet the parked car's vault and system disks hold no driver data and none of keyd's stored secrets (the device secret and every wrapped key); those are on the keystore disk | `gbcarve-s2-*.txt` |
| S3 Malicious app | A dropped program does not run (the app cannot read `/data`); the app's contacts read, fake vault, unlock and raw disk read are refused, and sentryd kills it after the refused contacts read (R04); the unlock never reaches vaultd (the app may not even connect to its channel). See "Limits" for what sentryd does not see | `transcript.txt` |
| S4 Crashes | A downloaded app's crash is core-dumped (the control); the nav app's identity and keyd leave no core; no driver data and none of keyd's stored secrets reach the disk. The plaintext keys exist only in memory, and only the stored secrets and the driver data are searched for | `gbcarve-s4-*.txt` |
| S5 Trace grab | Taking the kernel trace is refused and sentryd locks every vault (L4); a fresh login opens the driver's vault again | `transcript.txt` |
| S6 Monitor stopped, then losing events | With sentryd stopped, vaultd locks every vault by itself. A sentryd given too few trace buffers loses events, reports the drop gap (R12) and orders a lockdown. An app making refused requests is killed for the burst (R10) | `transcript.txt`, `audit-records.txt` |
| Canary killed | sentryd notices the silence and the vaults lock; SLM restarts canaryd | `transcript.txt`, `audit-records.txt` |
| Handover | Erase certificates, a boot-time erase, then no driver data and none of the old keys on any disk; the new owner starts empty | `gbcarve-after-*.txt` |
| S7 Forging the log | A downloaded app cannot even open the audit device; a compromised keyd cannot append a record, claim another service's source, fake an auditd-only event, or forge the record seal. The caller's type comes from the kernel, not the message | `transcript.txt`, `spoof-probe.txt` |
| S8 Audit log | The log verifies against the key the car reported (`gbctl audit-key`, in the transcript); every lockdown above is in it; a one-byte change is caught | `gbverify-*.txt` |

## Check it yourself

**Without QNX (about 2 minutes).** You need Linux with gcc or clang, make and the OpenSSL 3 headers.

```sh
make -f host.mk test        # every unit test, warnings as errors
make -f host.mk tools       # gbverify, gbcarve, gbconsole
build/host-cc-none/host/gbverify/gbverify \
    -f 709635b0020bde424262c33bd0f2e919518890e7e5d6c9f7d514a0a44694fc66 evidence/demo-run/audit.log
```

The last command verifies the demo car's audit log, all 14,098 records. To see the same log in the console, run gbconsole with the same `-f` fingerprint:

```sh
build/host-cc-none/host/gbconsole/gbconsole \
    -f 709635b0020bde424262c33bd0f2e919518890e7e5d6c9f7d514a0a44694fc66 evidence/demo-run/audit.log
```

**The full demo (QNX SDP 8.0 needed).** No prebuilt image is published. [CODELAB.md](CODELAB.md) builds both guests step by step; then run (about 6 minutes unattended):

```sh
GloveBox/demo/demo.sh -y <test image folder> <plain guest folder> <evidence folder>
```

Leave out `-y` to step through it with Enter. `demo/README.md` has the details.

**Quality gates, from the repository:**

- Host unit tests under gcc (warnings as errors) and clang with AddressSanitizer and UBSan.
- Line coverage of 93.78% of the portable code (gate 80%). The QNX-only files (`*_main.c`, `main.c`, `*_qnx.c`, about 3,670 of 15,800 lines) are not in it; they are exercised by the demo on QNX.
- libFuzzer targets for the wire codec, the access checks, the audit log format and the crypto layer.
- A trace check that every required test ID has a passing test.
- 14 of the 18 unit-test suites also run on the QNX target, under the secure test policy (`policy/learn-tests.sh`; the other 4 are the host tools and gbsvc, which is linked into the QNX services but has host tests only). The last run, 358 tests and 0 failures, is in `evidence/qnx-unit-tests.txt`.

## Test image and release image

The demo runs on a **test image**. Two things make it a test image, and both exist only so the story can be shown and checked:

- The root shell may start programs under any Glovebox type (the services', the UI's and the apps') and as the services' and the apps' users (`on -T … -u …`). The script uses this to drive logins and attacks over ssh, to restart sentryd with a test option in S6, and in S7 to run the spoofprobe attack client as keyd (`keyd_t`, UID 112).
- keyd writes its keys to a debug list, so gbcarve can show the keys on the keystore disk before a handover and gone after it. This code is compiled only into test builds.

The **release image** has neither. Its keyd contains no export code, it has no attack apps and no policy-learning tool, and qconn is never started (the binary is in the image, but started by hand as root it does not stay up). `/data` is mounted `noexec`, so no binary dropped there runs, whoever starts it. [CODELAB.md](CODELAB.md) Part 6 builds it, and `demo/release-check.sh` checks it: **19 of 19 checks passed** (`evidence/release-image/`; notes in `image/README.md`, "Release build"). On it, the root shell cannot act as the UI or an app. That is why the scenarios are not driven on it, and why the forensic results (S2, S4, the handover) are shown on the test image only.

## Limits, stated plainly

- **Tested on QEMU x86_64 only**, not on car hardware. The aarch64 build is configured but was not run.
- **Stand-ins:** `gbctl` stands in for the driver's UI. The key fob and the phone share are typed values, not real radio or Bluetooth exchanges.
- **The policy** was learned with QNX's `secpolgenerate`, then reviewed by hand (`policy/README.md` lists every rule removed or added).
- **Crash dumps:** on the test image, QNX's dumper may write a core file for downloaded apps (UID 123). It may not read the apps that get driver data, or the Glovebox services.
- **What stops a dropped program.** On the release image, `noexec` on `/data`. Pathtrust alone does not stop an app: on the test image, where `/data` keeps exec for the unit tests, the app's shell cannot read `/data` at all (it has no channel to the disk driver), but an app that starts a dropped binary itself with `posix_spawn` runs it. On the release image a root shell can still run a script by naming its interpreter (`sh /data/x`), or remount `/data` with exec; root keeps its mount rights.
- **R03 and R07 do not fire on QNX.** They are unit-tested only. The attacks they look for are refused in S3, but sentryd never sees them as path or exec refusals. An app's fake-vault attach is refused for the `pathspace` ability, and libsecpolev reports it only as an ability denial, with no path: R01 logs it (MEDIUM, `ability pathspace denied`, seq 6029 in `evidence/demo-run/audit-records.txt`), and the path rule R03 (HIGH, L3) is never reached. The kernel emitted no `untrusted_exec` denial in any test.
- **An attacker's MEDIUM refusals can be rate-capped.** sentryd keeps at most ten MEDIUM-or-lower records a second per source; past that it writes one "N records suppressed" line (`svc/sentryd/README.md`). In the saved S3 run, nine of malapp's MEDIUM-or-lower records were folded into one such line (seq 6021), while its two refused channel connects were kept (seq 6031 and 6032); in a faster burst they could be folded too, as can the connect refusal behind `gbctl`-as-root's `eperm`. The kept record of the kill (R04) and every higher-severity event are never capped.
- **The forensic carves have no positive control in the demo.** The system-disk searches (S2, S4, the handover) return `NONE`; the only in-run proof that the carve tool finds markers when they are present is the baseline, which carves a different disk. The marker `GBDEMO-APPMEM` that S4 writes into a downloadable app's core is deliberately left out of `markers.lst`, so it is not used to calibrate these searches.
- **Scenario numbering:** the canary chapter has no scenario number of its own.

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
