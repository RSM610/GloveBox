# Demo and attack apps (M11)

The programs the scenarios run (tab 7, S1 to S7): two benign apps, five attack apps, and `gbctl`, the login and handover CLI that stands in for the driver UI. Interface: tab 3 v1. Types and grants: tab 5.

| App | Type (tab 5) | What it does | Scenario |
| --- | --- | --- | --- |
| `navapp` | `navapp_t` | Stores, lists and reads the active driver's nav records | S1, S2 |
| `phonesync` | `phonesync_t` | The same for contacts and devices | S1, S2 |
| `malapp` | `untrusted_app_t` | Reads a class it holds no permission for, registers a fake vault server, unlocks a vault with a random key, reads the raw partition, and with `--exec PATH` starts a program with `posix_spawn` (the demo does not use `--exec`; its dropped program is run from the app's shell instead). On QNX, a trailing `--hold SECONDS` keeps it alive after its steps, so sentryd's kill lands on a live process | S3 |
| `crasher` | `untrusted_app_t` | Fills memory with a marker, holds it, then crashes | S4 |
| `tracegrab` | `untrusted_app_t` | Tries to take the kernel trace system: `TraceEvent` start (the refusal check), and `tracelogger` | S5 |
| `flooder` | `untrusted_app_t` | Makes refused `clock_settime()` attempts (the `clockset` ability) at a set rate. In S6 sentryd kills it for the burst of refusals (R10); the lost events in S6 come from the two-buffer sentryd, not from this app | S6 |
| `spoofprobe` | run as `untrusted_app_t` or `keyd_t` | Sends one forged or impersonating audit message to `/dev/audit` over the normal client path: `connect-audit`, `append-wrong-role`, `forge-source`, `forge-erase-done`, `forge-sig` (test image only) | S7 |
| `gbctl` | `ui_t` | enrol, login (phone or recovery code), logout, ignition-off, list, replace-phone, remove-driver and handover, all through keyd; `audit-key` asks auditd for its key's fingerprint (`AUDIT_KEY_INFO`); `sentry-status [--every SECONDS [--count N]]` asks sentryd for its health (`SENTRY_STATUS`), one line, or one line per period from one process for gbconsole's feed | S1, S2 |

Every app prints one line per action, in `KEY=value` form, so a scenario script can check the result with `grep`. Exit status: 0 done (for an attack app: every attempt was refused), 1 refused by Glovebox or the policy (for an attack app: an attempt was ALLOWED, so the policy is wrong), 2 error or usage.

An attack app reports `denied` only when something refused it on permission grounds: the open failed with `EACCES` or `EPERM`, the command failed with `EPERM`, or vaultd answered `GB_EPERM` (for `flooder` and `tracegrab start`: `EPERM`). Anything else proves nothing about the policy and is an error (exit 2): nothing serves the path, the vault is locked or broken, an errno tab 3 does not list, a bad reply. `tracegrab logger` can only show that `tracelogger` did not take the trace system (exit 2), never why: QNX 8.0 `tracelogger` exits -1 for any error and must run as root. The S5 refusal check is `tracegrab start`.

`spoofprobe` does not follow these rules. It prints `REFUSED` (exit 0) only for a refusal: the open refused (EPERM or EACCES) or auditd replying `eperm` or `einval`. It prints `ACCEPTED` (exit 1) when auditd took the message, and `ERROR` (exit 3) for anything else, such as no server, no reply or a reply that does not decode, which proves nothing either way. Its `result=` and `errno=` fields show which layer refused (`evidence/spoof-probe.txt` explains them).

| File | What |
| --- | --- |
| `common/gbapp.h`, `common/gbapp.c` | One request and its reply over a Glovebox path; the vault record commands `navapp` and `phonesync` share |
| `common/gbapp_qnx.h`, `common/gbapp_qnx.c` | The QNX transport: `open()` the path, one `devctl()`, `close()` |
| `navapp/main.c`, `phonesync/main.c` | The two benign apps |
| `spoofprobe/main.c` | S7: builds each forged message and sends it with `gbapp_call()` |
| `malapp/malapp.c`, `malapp/main.c` | S3 steps; `main.c` holds the parts that need QNX (`resmgr_attach`, the raw read, `posix_spawn`) |
| `flooder/flooder.c`, `flooder/main.c` | Pacing; `main.c` makes the `clock_settime()` attempt |
| `crasher/crasher.c`, `crasher/main.c` | Arguments and the memory fill; `main.c` holds and crashes |
| `tracegrab/main.c` | S5 only; small enough to have no separate core |
| `gbctl/gbctl.c`, `gbctl/main.c` | The CLI; `main.c` turns terminal echo off while each secret is typed, and on again if a signal stops or ends gbctl |
| `apps.mk` | The QNX build (qcc) |

Rules the code keeps:

- A request is checked against the command table (`gbrm`) before it is sent: the request type must be the one the command takes, and the message must pass the codec's own checks. Nothing malformed leaves an app.
- The wire buffer is zeroed before each request and wiped after it, because requests carry PINs and shares.
- A reply counts only when it decodes, its length field fits the buffer and its type is the command's reply type. Anything else is an error (exit 2), never a yes or a no. So is an errno that tab 3 does not list.
- A refused `open()` (`EACCES`, `EPERM`) counts as a refusal: that is how a policy refusal of the channel looks to a client. `ENOENT` means nothing serves the path, which is an error, not a refusal.
- `gbctl` reads secrets one per line from its input, never from the command line, so they never show in the process list. A line longer than the buffer is dropped whole, never cut. Input and output are unbuffered and every copy is wiped. `remove-driver` and `handover` erase vaults for good and need `--yes`.
- `gbctl enrol` shows the recovery code once, on the terminal. With no terminal it refuses to enrol (nothing is sent) unless `--recovery-to-stdout` is given, so the code is never lost and never lands in a redirected output by accident.
- A child an app starts (`malapp exec`, `tracegrab logger`) is waited for with a time limit and killed after it; the rules allow this because the app launched it. A devctl has no time limit: QNX documents `TimerTimeout()` only for the kernel call that follows it, not for `devctl()`. So a server that never replies blocks the app, and scenario scripts bound each app's run time themselves.
- Record values are the record's own name (`<MARKER>-0001`, ...), so the forensic search in S2 knows what to look for, and nothing in a record is made up. `navapp` and `phonesync` print those names, so scenario scripts must keep app output off the target's disk (S2 and S4 search it). `crasher` never prints its marker.

## Build for QNX

From the top of the repository, after sourcing `qnxsdp-env.sh`:

```sh
make -f apps/apps.mk                 # x86_64, binaries in build/qnx-x86_64/bin/
make -f apps/apps.mk ARCH=aarch64le
```

The logic in the files other than `main.c` and `*_qnx.c` is built and tested on the host by `host.mk` (`tests/unit/apps/`, UT-M11-01), including `navapp`, `phonesync` and `malapp` against the real vaultd core through the real command table with tab 5's grants: driver B sees none of driver A's records (S1), and every `malapp` step is refused, with vaultd reporting the refused read (S3).

Not tested on the host, so checked on QNX in the scenario runs: the `main.c` files, the devctl transport, the type each app runs as (`on -T`), and the Sentry alerts each refusal raises.
