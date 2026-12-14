# Glovebox

Per-driver encrypted vaults for a QNX 8.0 infotainment system. Each driver's data
gets its own Power-Safe encryption domain, it is erased when the car changes
hands, and a libsecpolev-based monitor (Sentry) locks every vault when it sees an
attack or goes blind.

Entry for the QNX Global Hackathon 2026, Automotive & Mobility. Built with
QNX SDP 8.0 under the QNX Everywhere non-commercial licence.

**Judges: start with [JUDGE.md](JUDGE.md)**: what Glovebox proves, the evidence, and how to check it.

## Build and test on any Linux host

You need gcc or clang, make and the OpenSSL 3 headers (`libssl-dev` on Debian or Ubuntu). No QNX licence is needed for this part.

```sh
make -f host.mk test                              # gcc, warnings are errors (objects in build/host-cc-none/)
make -f host.mk CC=clang SANITIZE=address,undefined test
sh tests/trace.sh                                 # every required test ID passed
make -f host.mk coverage                          # line coverage of the portable code in lib/, svc/, host/, apps/ (not the QNX-only *_main.c, main.c, *_qnx.c), gate 80%
make -f host.mk CC=clang fuzz                     # libFuzzer targets + seeds; run each for 60 s:
for t in build/fuzz/fuzz_*; do n=$(basename $t); mkdir -p build/fuzz/corpus/$n
  $t -max_total_time=60 -max_len=4300 build/fuzz/corpus/$n build/fuzz/seeds/$n; done
make -f host.mk tools                             # host tools: build/host-cc-none/host/{gbverify,gbcarve,gbconsole}/...
```

## Build for QNX

`apps/apps.mk` builds the demo and attack apps and `gbctl` with qcc (QNX SDP 8.0); see `apps/README.md`. Each server has its own makefile, run from the top of the repository: `make -f svc/<name>/<name>.mk [ARCH=x86_64|aarch64le]` for keyd, vaultd, auditd, canaryd, sentryd and gbmaint. vaultd needs the Encrypted Filesystem package (libfscrypto). Command lines:

```
keyd    -k <keystore partition> -i <identity file> -s <state dir> [-X <export file>]
vaultd  -r <vault dir> -m <vault mountpoint> -s <state dir> -i <identity file>
auditd  -l <log file> -k <key file> -a <anchor file> -s <state dir> [-e <gbmaint note>]
canaryd
sentryd -b <baseline file> -s <state dir> -f <F events/s> [-B <buffers>]
gbmaint -k <keystore partition> -V <vault partition> -m <vault mountpoint> -i <identity file>
        -n <note file> [-M <mkqnx6fs>]
```

`keyd -X` exists only in test builds (`keyd.mk DEBUG_EXPORT=1`), and `sentryd -B` is for testing only: sentryd refuses it when the policy has no `test_t` type, as on the release image. The exact arguments the image uses are in `image/snippets/slm.custom`.

The identity file is two lines: the device id as 32 lowercase hex digits, and the keystore epoch in decimal. keyd and vaultd both refuse to start without it, and keyd also when its keystore's epoch differs.

## Layout

| Path | What |
| --- | --- |
| `include/glovebox_msgs.h` | Interface contract v1: devctl subtypes, message structs, events, status codes |
| `include/gbproto.h`, `lib/gbproto/` | Canonical wire codec: fixed-width little-endian, one encoding per value |
| `include/gbrm.h`, `lib/gbrm/` | Which caller may send which command on which path; validation steps 1 to 5 |
| `include/gbcrypto.h`, `lib/gbcrypto/` | All cryptography, over OpenSSL 3: driver key derivation (scrypt), vault key wrapping (AES-256-GCM), Ed25519, SHA-256, HKDF-SHA256, recovery codes |
| `include/gbaudit.h`, `lib/gbaudit/` | Audit log format: record sealing (hash chain + Ed25519), erase certificates, log verification |
| `include/gbsvc.h`, `lib/gbsvc/` | What every server's QNX side shares that needs no QNX: the devctl serve path, client results, report building and its queue, the start counter, the identity file, number arguments |
| `include/gbfsync.h` | Makes a directory change durable; on QNX Power-Safe, where fsync() of a directory is refused, through a file on the same filesystem |
| `svc/keyd/` | keyd command logic, its raw-partition keystore, and its QNX side (`keyd_main.c`, built by `keyd.mk`) |
| `svc/vaultd/` | vaultd command logic, its encrypted record store, and its QNX side with the encryption domains (`vaultd_main.c`, `vaultd.mk`) |
| `svc/auditd/` | auditd command logic: the signed, hash-chained security log, and its QNX side (`auditd_main.c`, `auditd.mk`) |
| `svc/canaryd/` | canaryd tick schedule: the monitor's heartbeat source, and its QNX side (`canaryd_main.c`, `canaryd.mk`) |
| `svc/common/` | The QNX half keyd, vaultd, auditd and canaryd share (`gbsvc_qnx.c`): caller identity, calls to other servers, the report sender, the resource-manager plumbing |
| `svc/sentryd/` | sentryd: rule engine (R01-R14 without R08), response ladder, monitor health, gap reconstruction, heartbeat, and its QNX side (`sentryd_main.c`, built by `sentryd.mk`) |
| `host/gbverify/` | gbverify: checks a copy of the car's audit log, or follows it as it grows |
| `host/gbcarve/` | gbcarve: searches a raw disk image for markers, secret bytes and nonzero blocks |
| `host/gbconsole/` | gbconsole: the live console (vaults, monitor, timeline, alerts) over the verified audit log; `feed.sh` keeps its copy current |
| `demo/` | The end-to-end demo on the QEMU guests: `baseline.sh` (a plain head unit leaks after a factory reset) and `demo.sh` (Glovebox, every chapter checked, evidence saved) |
| `apps/common/` | The client the apps share: one request and its reply over a Glovebox path, and the QNX devctl transport |
| `apps/navapp/`, `apps/phonesync/` | Benign demo apps: store, list and read the active driver's records |
| `apps/malapp/`, `apps/crasher/`, `apps/tracegrab/`, `apps/flooder/`, `apps/spoofprobe/` | Attack apps for scenarios S3, S4, S5, S6 and S7 |
| `apps/gbctl/` | gbctl: the login and handover CLI that stands in for the driver UI |
| `apps/apps.mk` | QNX build of the apps (qcc) |
| `svc/*/*.mk` | QNX build of each server (qcc) |
| `tests/unit/` | Unity tests; the comment above each test names its tab 7 ID |
| `tests/fuzz/` | libFuzzer targets and the seed generator |
| `tests/test-ids.txt` | Tab 7 test IDs that must be covered; checked by `tests/trace.sh` |
| `third_party/unity/` | Unity v2.6.1 (MIT), unchanged |

## References in these documents

- **"tab N"** (tab 0 to 10) names a section of the team's design document: requirements, threat model, interfaces, policy, tests. That document is not published here; each README repeats what it relies on.
- **"results N"**, **"stage 1"**, **"spike S1/S2"** name test runs and early experiments on the QEMU guests (Dec 6 to 12). Their logs are not in the repository; what they found is written where it matters. One full demo run is saved in `evidence/`.
- **Test IDs** (`UT-…`) are listed in `tests/test-ids.txt`, and the comment above each test names its ID.

## Rules the code follows

- C11 everywhere, tests included, and POSIX `sh` for the scripts. Nothing else.
- Fail closed: any error leaves vaults locked.
- Signatures and hashes cover serialized bytes, never raw struct memory.
- Every test carries its requirement ID; CI fails if a required ID has no passing test.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
