# Software bill of materials

What Glovebox is made of, what it links against, and under which licence. The library lists below were read from the built binaries: `readelf -d` for the QNX side, `ldd` for the host tools.

## Glovebox's own code

Licence: **Apache-2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)). All of it is in this repository.

| Part | Where |
|---|---|
| Services: keyd, vaultd, auditd, sentryd, canaryd, gbmaint | `svc/` |
| Shared libraries: gbproto, gbrm, gbcrypto, gbaudit, gbsvc | `lib/`, `include/` |
| Apps: gbctl, navapp, phonesync; attack apps malapp, crasher, tracegrab, flooder, spoofprobe (test images only) | `apps/` |
| Host tools: gbverify, gbcarve, gbconsole | `host/` |
| Image configuration, policy, demo scripts | `image/`, `policy/`, `demo/` |

## Third-party code in this repository

| Component | Version | Licence | Used for | Shipped in the image or tools? |
|---|---|---|---|---|
| Unity (ThrowTheSwitch) | 2.6.1, unchanged | MIT (`third_party/unity/LICENSE.txt`) | Unit tests | No: tests only |

There is no other vendored code.

## Libraries linked at run time

### On the car (QNX SDP 8.0, x86_64)

| Library | From | Licence | Linked by |
|---|---|---|---|
| `libcrypto.so.3`: OpenSSL 3.0.22 | QNX SDP 8.0 target | Apache-2.0 | auditd, vaultd, keyd, canaryd, sentryd, gbmaint, gbctl, malapp |
| `libsecpol.so.1`: security policy queries | QNX SDP 8.0 | QNX licence | auditd, vaultd, keyd, canaryd, sentryd |
| `libsecpolev.so.1`: security policy event monitoring | QNX SDP 8.0 | QNX licence | sentryd |
| `libfscrypto.so.1`: Power-Safe encryption domains | QNX SDP 8.0, Encrypted Filesystem package | QNX licence | vaultd |
| `libslog2.so.1`: system logger | QNX SDP 8.0 | QNX licence | auditd |
| `libc.so.6`, `libgcc_s.so.1` | QNX SDP 8.0 | QNX licence | every binary |

navapp, phonesync, crasher, tracegrab, flooder and spoofprobe link only `libc` and `libgcc_s`.

### On the host (gbverify, gbcarve, gbconsole)

| Library | From | Licence |
|---|---|---|
| `libcrypto.so.3`: OpenSSL 3 | the host system (Fedora 44: 3.5.9) | Apache-2.0 |
| `libc`, `libm`, `libz` | the host system | LGPL-2.1+ (glibc), zlib licence |

## QNX components the image uses

These come from QNX SDP 8.0, used under the **QNX Everywhere non-commercial licence**. They are not redistributed in this repository, and no prebuilt image is published.

| Component | Role |
|---|---|
| QNX OS 8.0 (procnto, devb, io-sock, sshd and the rest of mkqnximage's base image) | The operating system |
| SLM (System Launch and Monitor) | Starts and restarts the Glovebox services |
| Security policy (secpol) and `secpolcompile` | Types, channels and abilities |
| Power-Safe filesystem (qnx6) and `mkqnx6fs` | The vault filesystem (also run by gbmaint and gb-provision.sh) |
| `dumper` | Crash dumps (allowed for UID 123 only) |
| `mkqnximage` | Builds the QEMU images |

## What each image contains from Glovebox

Set by `image/apply.sh` (boot image unless noted):

| | Release image | Test image |
|---|---|---|
| auditd, vaultd, canaryd, sentryd, gbmaint, gbctl | yes | yes |
| keyd | release build (no export code) | test build (`DEBUG_EXPORT=1`) |
| navapp, phonesync | yes | yes |
| malapp, crasher, tracegrab, flooder, spoofprobe | no | yes |
| gb-mount.sh, gb-provision.sh, sentry_baseline.conf | yes | yes |
| libsecpolev, libfscrypto, mkqnx6fs (from the SDP, into the boot image for pathtrust) | yes | yes |
| fsencrypt (system partition) | no | yes |
| qconn (remote debug agent, mkqnximage's default, not a Glovebox component) | in the image, not started | in the image, started |
| Policy | `glovebox.secpol` + `glovebox-learned.secpol` | the same + `glovebox-test-launch.secpol` |

## Build tools (not shipped)

| Tool | Version used |
|---|---|
| qcc (gcc for QNX) | QNX SDP 8.0 |
| gcc or clang | the host's; clang for the sanitizers and libFuzzer |
| GNU make | the host's |
| QEMU with KVM | 10.2 (to run the guests) |
