# Glovebox

Per-driver encrypted vaults for a QNX 8.0 infotainment system. Each driver's data
gets its own Power-Safe encryption domain, it is erased when the car changes
hands, and a libsecpolev-based monitor (Sentry) locks every vault when it sees an
attack or goes blind.

Entry for the QNX Global Hackathon 2026, Automotive & Mobility. Built with
QNX SDP 8.0 under the QNX Everywhere non-commercial licence.

> **Status (Dec 3, 2026, PKT):** repo skeleton, the interface header (tab 3 v1), the
> message codec `libgbproto` (M1), the command table `libgbrm` (M3) and the crypto
> library `libgbcrypto` (M2), with unit tests and fuzz targets. Nothing in `svc/`,
> `host/`, `policy/` or `image/` is built yet.

## Build and test on any Linux host

You need gcc or clang, make and the OpenSSL 3 headers (`libssl-dev` on Debian or Ubuntu). No QNX licence is needed for this part.

```sh
make -f host.mk test                              # gcc, warnings are errors (objects in build/host-gcc-none/)
make -f host.mk CC=clang SANITIZE=address,undefined test
sh tests/trace.sh build/test-results              # every required test ID passed
make -f host.mk coverage                          # line coverage of lib/, gate 80%
make -f host.mk CC=clang fuzz                     # libFuzzer targets + seeds
```

The QNX cross-build (qcc for x86_64), the security policy and the image come with
P1 and need QNX SDP 8.0.

## Layout

| Path | What |
| --- | --- |
| `include/glovebox_msgs.h` | Interface contract v1: devctl subtypes, message structs, events, status codes |
| `include/gbproto.h`, `lib/gbproto/` | Canonical wire codec: fixed-width little-endian, one encoding per value |
| `include/gbrm.h`, `lib/gbrm/` | Which caller may send which command on which path; validation steps 1 to 5 |
| `include/gbcrypto.h`, `lib/gbcrypto/` | All cryptography, over OpenSSL 3: driver key derivation (scrypt), vault key wrapping (AES-256-GCM), Ed25519, SHA-256, recovery codes |
| `svc/keyd/` | keyd core and keystore; QNX resource manager not started |
| `svc/` | vaultd, sentryd, canaryd, auditd, gbmaint (not started) |
| `host/` | gbverify, gbcarve (not started) |
| `policy/`, `image/`, `apps/` | Security policy, QNX image and SLM config, demo apps (not started) |
| `tests/unit/` | Unity tests; the comment above each test names its tab 7 ID |
| `tests/fuzz/` | libFuzzer targets and the seed generator |
| `tests/test-ids.txt` | Tab 7 test IDs that must be covered; checked by `tests/trace.sh` |
| `third_party/unity/` | Unity v2.6.1 (MIT), unchanged |

## Rules the code follows

- C11 everywhere, including host tools and tests. POSIX `sh` only for CI glue.
- Fail closed: any error leaves vaults locked.
- Signatures and hashes cover serialized bytes, never raw struct memory.
- Every test carries its requirement ID; CI fails if a required ID has no passing test.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
