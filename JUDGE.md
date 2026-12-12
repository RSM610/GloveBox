# Glovebox: a guide for judges

**Glovebox gives every driver of a QNX 8.0 head unit their own encrypted vault. The vaults are erased provably when the car is sold, and a monitor locks every vault when it sees an attack or loses sight of the system.**

QNX Global Hackathon 2026, Automotive & Mobility. Built on QNX SDP 8.0 (QNX Everywhere non-commercial licence). Licence: Apache-2.0.

## The problem, in one result

A typical head unit keeps each driver's navigation history, contacts and paired phones in ordinary files. A "factory reset" deletes the files, but not the data.

`demo/baseline.sh` shows this on a plain QNX guest. It stores two drivers' data, factory resets the unit, and searches the disk image. **All 10 records are still there** ([evidence/demo-run/baseline/gbcarve-headunit.txt](evidence/demo-run/baseline/gbcarve-headunit.txt)).

The same search on a Glovebox car finds **nothing**: not while it is parked, not after a crash, and not after a handover ([evidence/](evidence/README.md)).

## What Glovebox is

Five services, each started by SLM under its own security type and its own non-root user, and confined by a secure QNX security policy:

| Service | Job |
|---|---|
| **vaultd** | One vault per driver. Each vault is its own Power-Safe encryption domain, record names are keyed hashes and values are sealed. Only the driver at the wheel is unlocked, and only while the monitor is healthy. |
| **keyd** | The keystore. A driver logs in with a PIN and a share held on their phone, plus the car's key fob ID when there is one. The keystore's device secret is mixed in as a salt, and a handover replaces it. A recovery code replaces a lost phone. Wrong PINs are counted and lock the driver out. |
| **auditd** | A signed (Ed25519), hash-chained security log. Any change to it is detected, off the car, by `gbverify`. |
| **sentryd** | The monitor, built on libsecpolev. It watches the kernel's security events against 13 rules (R01–R14; R08 is not built) and responds in levels: log (L0), alert (L1), pause the app (L2), kill the app (L3), lock every vault (L4). |
| **canaryd** | A heartbeat that proves the monitor still sees events. If the canary goes quiet, sentryd assumes it is blind and locks the vaults. |

At boot, **gbmaint** runs before any of them. After a handover it overwrites both Glovebox disks, and each erased vault gets a signed erase certificate in the audit log.

Host tools (Linux, no QNX needed): **gbverify** checks a copy of the audit log, **gbcarve** searches a disk image the way a forensic examiner would, and **gbconsole** is a live terminal console over the verified log.

## What the demo proves

`demo/demo.sh` runs the whole story on the QEMU test image. What each chapter claims is a scripted PASS/FAIL check, and the evidence is saved. In the run in [evidence/demo-run/](evidence/demo-run/checks.txt), **73 of 73 checks passed**.

| Chapter | What happens | Shown by |
|---|---|---|
| Baseline | A plain head unit leaks both drivers' data after a factory reset | `baseline/` |
| A new car | Provisioning, then all five services start under their types; the policy-learning tool is absent | `checks.txt` |
| S1 Two drivers | Each driver sees only their own data (checked both ways); a wrong PIN is refused | `transcript.txt` |
| S2 Lost phone, parked car | Recovery code, new phone, old phone refused. The parked car's vault and system disks hold no driver data and none of the keys; the keys are on the keystore disk | `gbcarve-s2-*.txt` |
| S3 Malicious app | A dropped binary is refused (pathtrust); the app's contacts read, fake vault, unlock and raw disk read are refused, and sentryd kills it | `transcript.txt` |
| S4 Crashes | A downloaded app's crash is core-dumped (the control); the nav app's identity and keyd leave no core; no data or keys reach the disk | `gbcarve-s4-*.txt` |
| S5 Trace grab | Taking the kernel trace is refused and sentryd locks every vault (L4); a fresh login opens the driver's vault again | `transcript.txt` |
| S6 Monitor stopped, then losing events | With sentryd stopped, vaultd locks every vault by itself. A sentryd given too few trace buffers loses events, reports the drop gap (R12) and orders a lockdown. An app making refused requests is killed for the burst (R10) | `transcript.txt`, `audit-records.txt` |
| Canary killed | sentryd notices the silence and the vaults lock; SLM restarts canaryd | `transcript.txt`, `audit-records.txt` |
| Handover | Erase certificates, a boot-time erase, then no driver data and none of the old keys on any disk; the new owner starts empty | `gbcarve-after-*.txt` |
| S8 Audit log | The log verifies against the key the car reported (`gbctl audit-key`, in the transcript); every lockdown above is in it; a one-byte change is caught | `gbverify-*.txt` |

## Check it yourself

**Without QNX (about 2 minutes).** You need Linux with gcc or clang, make and the OpenSSL 3 headers.

```sh
make -f host.mk test        # every unit test, warnings as errors
make -f host.mk tools       # gbverify, gbcarve, gbconsole
build/host-cc-none/host/gbverify/gbverify \
    -f 007ea4c8987718704fd9195b18c7a1a0a5be2fd1df067735853fe279f427866a evidence/demo-run/audit.log
```

The last command verifies the demo car's audit log, all 12,667 records. To see the same log in the console, run gbconsole with the same `-f` fingerprint:

```sh
build/host-cc-none/host/gbconsole/gbconsole \
    -f 007ea4c8987718704fd9195b18c7a1a0a5be2fd1df067735853fe279f427866a evidence/demo-run/audit.log
```

**The full demo (QNX SDP 8.0 needed).** No prebuilt image is published. [CODELAB.md](CODELAB.md) builds both guests step by step; then run (about 5 minutes unattended):

```sh
GloveBox/demo/demo.sh -y <test image folder> <plain guest folder> <evidence folder>
```

Leave out `-y` to step through it with Enter. `demo/README.md` has the details.

**Quality gates, from the repository:**

- Host unit tests under gcc (warnings as errors) and clang with AddressSanitizer and UBSan.
- Line coverage of 93.75% of the portable code (gate 80%). The QNX-only files (`*_main.c`, `main.c`, `*_qnx.c`, about 3,450 of 15,600 lines) are not in it; they are exercised by the demo on QNX.
- libFuzzer targets for the wire codec, the access checks, the audit log format and the crypto layer.
- A trace check that every required test ID has a passing test.
- 14 of the 18 unit-test suites also run on the QNX target, under the secure test policy (`policy/learn-tests.sh`; the other 4 are the host tools and a host-only library). The last run, 354 tests and 0 failures, is in `evidence/qnx-unit-tests.txt`.

## Test image and release image

The demo runs on a **test image**. Two things make it a test image, and both exist only so the story can be shown and checked:

- The root shell may start programs under any Glovebox type (the services', the UI's and the apps') and as sentryd's and the apps' users (`on -T … -u …`). The script uses this to drive logins and attacks over ssh, and to restart sentryd with a test option in S6.
- keyd writes its keys to a debug list, so gbcarve can show the keys on the keystore disk before a handover and gone after it. This code is compiled only into test builds.

The **release image** has neither. Its keyd contains no export code, it has no attack apps, no qconn and no policy-learning tool, and nothing on `/data` can run. It was built and booted, and `demo/release-check.sh` checks it: **19 of 19 checks passed** (`evidence/release-image/`, build notes in `image/README.md`, "Release build"). On it, the root shell cannot act as the UI or an app. That is why the scenarios are not driven on it.

## Limits, stated plainly

- **Tested on QEMU x86_64 only**, not on car hardware. The aarch64 build is configured but was not run.
- **Stand-ins:** `gbctl` stands in for the driver's UI. The key fob and the phone share are typed values, not real radio or Bluetooth exchanges.
- **The policy** was learned with QNX's `secpolgenerate`, then reviewed by hand (`policy/README.md` lists every rule removed or added).
- **Crash dumps:** on the test image, QNX's dumper may write a core file for downloaded apps (UID 123). It may not read the apps that get driver data, or the Glovebox services.
- **Scenario numbering:** the canary chapter has no scenario number of its own.

## Where to read more

| | |
|---|---|
| `ARCHITECTURE.md` | How it fits together: diagrams of the services, the keys, a login, the monitor and the handover |
| `CODELAB.md` | Step by step: build, test, build both guests, run the demo |
| `SBOM.md` | What it is made of and links against, with licences |
| `README.md` | Building, the source layout, the rules the code follows |
| `demo/README.md` | The demo and baseline scripts, chapter by chapter |
| `evidence/README.md` | The saved run and how to check it |
| `image/README.md` | How the image starts Glovebox, its hardening, the release build |
| `policy/README.md` | The security policy and its review |
| `svc/*/README.md`, `host/*/README.md`, `apps/README.md` | Each service, tool and app |
