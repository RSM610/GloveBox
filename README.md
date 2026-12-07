# Glovebox

Per-driver encrypted vaults for a QNX 8.0 infotainment system. Each driver's data
gets its own Power-Safe encryption domain, it is erased when the car changes
hands, and a libsecpolev-based monitor (Sentry) locks every vault when it sees an
attack or goes blind.

Entry for the QNX Global Hackathon 2026, Automotive & Mobility. Built with
QNX SDP 8.0 under the QNX Everywhere non-commercial licence.

## Build and test on any Linux host

You need gcc or clang, make and the OpenSSL 3 headers (`libssl-dev` on Debian or Ubuntu). No QNX licence is needed for this part.

```sh
make -f host.mk test                              # gcc, warnings are errors (objects in build/host-gcc-none/)
make -f host.mk CC=clang SANITIZE=address,undefined test
sh tests/trace.sh build/test-results              # every required test ID passed
make -f host.mk coverage                          # line coverage of lib/, svc/, host/ and apps/, gate 80%
make -f host.mk CC=clang fuzz                     # libFuzzer targets + seeds
make -f host.mk tools                             # host tools: build/host-gcc-none/host/{gbverify,gbcarve}/...
```

## Build for QNX

`apps/apps.mk` builds the demo and attack apps and `gbctl` with qcc (QNX SDP 8.0); see `apps/README.md`. `svc/sentryd/sentryd.mk` builds sentryd the same way. keyd, vaultd, auditd and canaryd have no QNX side yet.

## Layout

| Path | What |
| --- | --- |
| `include/glovebox_msgs.h` | Interface contract v1: devctl subtypes, message structs, events, status codes |
| `include/gbproto.h`, `lib/gbproto/` | Canonical wire codec: fixed-width little-endian, one encoding per value |
| `include/gbrm.h`, `lib/gbrm/` | Which caller may send which command on which path; validation steps 1 to 5 |
| `include/gbcrypto.h`, `lib/gbcrypto/` | All cryptography, over OpenSSL 3: driver key derivation (scrypt), vault key wrapping (AES-256-GCM), Ed25519, SHA-256, recovery codes |
| `include/gbaudit.h`, `lib/gbaudit/` | Audit log format: record sealing (hash chain + Ed25519), erase certificates, log verification |
| `include/gbfsync.h` | Makes a directory change durable; on QNX Power-Safe, where fsync() of a directory is refused, through a file on the same filesystem |
| `svc/keyd/` | keyd command logic and its raw-partition keystore |
| `svc/vaultd/` | vaultd command logic and its encrypted record store |
| `svc/auditd/` | auditd command logic: the signed, hash-chained security log |
| `svc/canaryd/` | canaryd tick schedule: the monitor's heartbeat source |
| `svc/sentryd/` | sentryd: rule engine (R01-R14 without R08), response ladder, monitor health, gap reconstruction, heartbeat, and its QNX side (`sentryd_main.c`, built by `sentryd.mk`) |
| `host/gbverify/` | gbverify: checks a copy of the car's audit log, or follows it as it grows |
| `host/gbcarve/` | gbcarve: searches a raw disk image for markers, secret bytes and nonzero blocks |
| `apps/common/` | The client the apps share: one request and its reply over a Glovebox path, and the QNX devctl transport |
| `apps/navapp/`, `apps/phonesync/` | Benign demo apps: store, list and read the active driver's records |
| `apps/malapp/`, `apps/crasher/`, `apps/tracegrab/`, `apps/flooder/` | Attack apps for scenarios S3, S4, S5 and S6 |
| `apps/gbctl/` | gbctl: the login and handover CLI that stands in for the driver UI |
| `apps/apps.mk` | QNX build of the apps (qcc) |
| `svc/sentryd/sentryd.mk` | QNX build of sentryd (qcc) |
| `tests/unit/` | Unity tests; the comment above each test names its tab 7 ID |
| `tests/fuzz/` | libFuzzer targets and the seed generator |
| `tests/test-ids.txt` | Tab 7 test IDs that must be covered; checked by `tests/trace.sh` |
| `third_party/unity/` | Unity v2.6.1 (MIT), unchanged |

## Rules the code follows

- C11 everywhere, tests included. POSIX `sh` only for CI glue.
- Fail closed: any error leaves vaults locked.
- Signatures and hashes cover serialized bytes, never raw struct memory.
- Every test carries its requirement ID; CI fails if a required ID has no passing test.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
