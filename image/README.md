# Glovebox image configuration

How the QEMU (mkqnximage) image runs Glovebox: started at boot by SLM, each service under its own type and its own non-root user, with the erase step before anything else, and a hardened filesystem layout. The policy side is in `policy/`.

| File | What |
| --- | --- |
| `apply.sh` | Writes this configuration into a mkqnximage folder's `local/snippets` and prints the build command. `test` or `release`. |
| `snippets/slm.custom` | The SLM components: `gb-gbmaint`, `gb-mount`, `gb-auditd`, `gb-vaultd`, `gb-keyd`, `gb-canaryd`, `gb-sentryd` (module `glovebox`) |
| `snippets/ifs_start.~30.builtin` | Replaces mkqnximage's own: starts SLM with `-R 5/min -b 2`, and with `-V` instead of mkqnximage's `-Vvv` |
| `snippets/uids.custom`, `passwd_file.custom`, `group_file.custom` | One user and group per service and app |
| `snippets/data_files.custom` | `/data/glovebox`: each service's private state directory, the gbmaint note, the logs; the `/data/vault` mountpoint |
| `snippets/profile.custom` | `umask 022` for logins |
| `gb-mount.sh` | Run by SLM each boot after gbmaint: mounts the vault partition, hands the devices to their users |
| `gb-provision.sh` | Run once on a new car (or test image): new disks, identity and state |

## Start-up (C7, SR-20, SR-21)

SLM is the supervisor. It runs as `slm_t` (mkqnximage's type for it), and the policy lets it start the Glovebox types and nothing else beyond its own (`glovebox.secpol`, "the supervisor").

```
root-fs -> gb-gbmaint -> gb-mount  -> gb-vaultd -> gb-keyd -> gb-canaryd -> gb-sentryd
                      -> gb-auditd ->
```

| Component | Type | User | Waits for | On failure |
| --- | --- | --- | --- | --- |
| `gb-gbmaint` | `gbmaint_t` | root | exit 0 (up to 10 min: a 256 MB overwrite) | started again; until it exits 0 nothing after it starts |
| `gb-mount` | `slm_t` | root | exit 0 | the same: no vault, no vaultd or keyd |
| `gb-auditd` | `auditd_t` | `gb-auditd` (110) | `/dev/audit` | restart |
| `gb-vaultd` | `vaultd_t` | `gb-vaultd` (111) | `/dev/vault/admin` | restart |
| `gb-keyd` | `keyd_t` | `gb-keyd` (112) | `/dev/keyd` | restart |
| `gb-canaryd` | `canaryd_t` | `gb-canaryd` (113) | — | restart |
| `gb-sentryd` | `sentryd_t` | `gb-sentryd` (114) | `/dev/sentry/status` | restart |

- **Restarts:** a service that ends abnormally (a crash, a SIGKILL) is restarted after 2 s, then 4 s, 6 s and so on; after 5 restarts in a minute it stays stopped. A service that exits normally (SIGTERM) is not restarted. These limits are SLM's `-b 2 -R 5/min`, given for the whole of SLM, so they also apply to mkqnximage's own components; the Glovebox components also set `repair backoff="2"` themselves. A component at its limit is logged as `terminated unexpectedly`, at high severity. SLM runs at its default slog2 level (`-V`, not mkqnximage's `-Vvv`): at `-Vvv` it logged a `Retry start action` line every 100 ms for as long as the component stayed stopped, which wrapped the slog2 buffer (results11).
- **Order:** gbmaint first, so an erase is finished before any service can see the partitions. auditd starts after it so the erase is logged in the same boot (`auditd -e`). canaryd starts before sentryd, so sentryd sees a canary within 2P + grace and raises no R13. vaultd and keyd wait for the vault mount.
- **Dependencies are stateless:** a restarted service doesn't take the others down. Each reconnects on its own: keyd waits for vaultd, vaultd stays locked until sentryd is HEALTHY again.
- **Logs:** each service's stdout and stderr go to `/data/glovebox/log/<name>/<name>.log`, a folder only that service's user (and root) can use; gbmaint and gb-mount, which run as root, log to `/data/glovebox/log/boot/`, root's alone. No log folder is writable by anyone else, so nobody can put a symlink where a log will be opened.

## Users and devices

| User (uid) | Owns |
| --- | --- |
| `gb-auditd` (110) | `/data/glovebox/audit`, `st-audit` |
| `gb-vaultd` (111) | the `/data/vault` mountpoint and `/data/vault/v`; `st-vault` |
| `gb-keyd` (112) | `/dev/hd2` (the keystore partition, mode 0600, every boot); `st-keyd` |
| `gb-canaryd` (113) | nothing |
| `gb-sentryd` (114) | `st-sentry` |
| `gb-navapp` (120), `gb-phonesync` (121), `gb-ui` (122), `gb-untrusted` (123) | the apps' users (learn.sh and the scenarios start them with `on -T <type> -u <uid>`) |

Each service refuses a state directory or device that isn't its own with no group or other access, so these owners are required, not cosmetic. They keep the services and apps out of each other's files; they do not keep root out (JUDGE.md, "Limits").

- **vaultd needs no root:** every `fs_crypto_domain_*()` call needs the caller to be in the group that owns the filesystem's mountpoint (QNX `fs_crypto` reference). `gb-mount.sh` gives the mountpoint to `gb-vaultd:gb-vaultd` each boot. That includes the boot after gbmaint has rebuilt the filesystem, because mkqnx6fs has no owner option.
- **sentryd** reads other processes' `/proc` entries and sends L2 and L3 signals. As non-root, each is an ability its type must hold: `xprocess_query` (for root, sshd's UID 15, the platform UIDs, the services and the apps: `policy/README.md` has the list) and `signal` (9 for L3, 23 and 25 for L2's SIGSTOP and SIGCONT). Its threads run at FIFO 30 to 40 without a `priority` ability (`pidin` shows `40f` and `30f`).
- **gbmaint** stays root: it overwrites both raw partitions and runs mkqnx6fs, once, before anything else runs.

## Hardening (C8, SR-12)

| Setting | Where | Effect |
| --- | --- | --- |
| `--pathtrust=yes` | mkqnximage | Only the boot image (IFS) is trusted, and running or loading anything from elsewhere needs the `untrusted_exec` ability. Every Glovebox binary, `libsecpolev`, `libfscrypto` and `mkqnx6fs` are therefore in the IFS. Pathtrust is not what stops a dropped program (checked on both images, Dec 12): on the test image the kernel let `untrusted_app_t` start a dropped binary with `posix_spawn`, and emitted no `untrusted_exec` denial. The app's shell is refused only because the app has no channel to the disk driver. On the release image the next row stops it. |
| `--secure-data=nosuid` (test), `noexec` (release) | mkqnximage | `/data` (and `/tmp`, which is on it) never honours set-uid bits. In the release image no binary on it runs, whoever starts it: the shell, `on`, `env` and `xargs` all get "Permission denied". A script still runs if its interpreter is named (`sh /data/x`), and root can remount `/data` with exec. Test images keep exec on `/data` for the unit tests and scripts. |
| `nosuid,noexec` on `/data/vault` | `gb-mount.sh` | The vault holds records only |
| `umask 022` | `profile.custom` | Files a login creates are not group- or world-writable. The services set their own modes explicitly. |
| qconn not started | `apply.sh release` | The release image never starts the remote debug agent (mkqnximage's SLM config minus qconn). The binary is still in the image; started by hand as root, it does not stay up |
| no debug export | `apply.sh release` | The release keyd has no `-X`, and `apply.sh` refuses a keyd that contains it |

## Building

```sh
source <SDP>/qnxsdp-env.sh
make -f svc/<each>/<each>.mk ARCH=x86_64; make -f apps/apps.mk ARCH=x86_64
make -f svc/keyd/keyd.mk ARCH=x86_64 DEBUG_EXPORT=1          # test images
image/apply.sh <mkqnximage folder> test                     # or release
cd <mkqnximage folder> && mkqnximage <the options apply.sh prints>
```

Then, on the target, once: `gb-provision.sh --yes`, and reboot. Until a car is provisioned, `gb-mount` fails, so vaultd and keyd never start (fail closed). `policy/learn-host.sh` does the provisioning as its first phase.

## Release build (Dec 12)

[CODELAB.md](../CODELAB.md) Part 6 has every step, including the folder, its scripts and the ssh key. Built in its own mkqnximage folder (`vm-release/`), from the QNX build of Part 3, step 1 (its release keyd; the `DEBUG_EXPORT` build goes to a separate folder). The policy is `glovebox.secpol` followed by `glovebox-learned.secpol`, without `glovebox-test-launch.secpol`. The other options are the test image's, except `--secure-data`:

```sh
cat policy/glovebox.secpol policy/glovebox-learned.secpol > <folder>/glovebox-release.secpol
image/apply.sh <folder> release
cd <folder> && mkqnximage --type=qemu --arch=x86_64 --slm=yes --pathtrust=yes --secure-data=noexec \
    --secpol=secure --policy=$PWD/glovebox-release.secpol --ssh-ident=<key>.pub \
    --data-size=512 --ram=2G --clean --noprompt
```

Checked on the booted guest. `demo/release-check.sh <folder> <evidence folder>` runs these checks (25 of them; the last run, all passed, is in `evidence/release-image/`):

- **Before `gb-provision.sh`:** only auditd runs. gb-mount refuses the blank vault partition, so vaultd, keyd, canaryd and sentryd never start (fail closed).
- **After `gb-provision.sh` and a reboot:** all five services run under their own types, the vault is mounted, and gbmaint logs `no erase pending`.
- **Priorities:** procnto runs with `-P 20s`, the root shell asking for priority 30 gets 19, and sentryd's reader thread runs at 40. `apply.sh` adds `-P 20s` to procnto in mkqnximage's `boot.builtin` (both images). The priority ability goes only to sentryd, auditd and vaultd (20 to 40, `glovebox.secpol`) and to the platform programs measured above 19 without the cap (`glovebox-learned.secpol`, last rule; `policy/README.md`).
- **Absent:** neither qconn nor the crash dumper is running (mkqnximage's `startup.sh` still has a qconn line, but the SLM configuration from `apply.sh` starts neither). `secpol -t test_t` finds no such type, sentryd refuses its test option `-B` (exit 2, the policy has no `test_t`), and every process but procnto has a policy type. There is no `/dev/secpolgenerate`, none of the attack apps or `fsencrypt`, and keyd writes no `export.list`.
- **The root shell cannot act as the UI or an app.** `on -T ui_t …` gets "Operation not permitted", and gbctl run as root gets `eperm`. Enrolment and login therefore cannot be driven over ssh on a release image; the scenarios run on the test image, whose binaries differ only by keyd's export code. The refused `on -T` produced no refused-ability event. gbctl's `eperm` is the policy refusing the connect itself — only keyd, vaultd, sentryd and the UI may open auditd's channel (`glovebox.secpol`; the test image adds the unit tests), so no request reaches auditd to be denied by name. That connect refusal is not absent from the log either: sentryd's MEDIUM rate cap can fold it into a "records suppressed" count rather than a record of its own.
- **No binary on `/data` or `/tmp` runs.** A copy of `ls` put on either gets "cannot execute - Permission denied". (A script still runs through `sh`, and root can remount `/data` with exec: see Hardening.)
- **Root still reaches files and disks.** Root cannot take a Glovebox type or open a Glovebox channel, but it can read the audit signing key, read and write the raw partitions, and read the services' private folders: file permissions do not stop root. What that allows, and what still catches it, is in JUDGE.md, "Limits".
- **The audit log** copied off the car verifies whole with gbverify (3,875 records in the saved run; the count varies by run). No Glovebox service type was refused anything. The only denials were the root shell's: its own `mount` listing, which sentryd reported as R10 without a kill (`not an app process`), and the priority check's request for 30 (`ability priority denied`, R01, MEDIUM). Provisioning and boot start many short processes, so the flood rule may also name the root shell, devb or dhcpcd (`HIGH FLOOD ... rule=R11`): R11 names any type but acts only on apps.

## Checked on the target

These were written from the QNX documentation before the first run. Each now holds on the QEMU guests:

- **A file in `local/snippets` replaces mkqnximage's builtin snippet of the same name.** SLM runs at `-V` from `ifs_start.~30.builtin`, and the release image, built with its own `slm.builtin`, runs no qconn.
- **devb keeps `chown`/`chmod` on `/dev/hd2`.** keyd, running as `gb-keyd`, opens the keystore partition on every boot (the demo lists `/dev/hd2` owned by 112, mode 0600).
- **`mount -o crypto=enable,nosuid,noexec` is accepted for qnx6.** `gb-mount.sh` stops the boot if that mount fails, and vaultd refuses to start on a vault filesystem without encryption. Both start on every demo boot.
- **SLM opens each component's log file as that component's user.** Every service writes its log in its own 0700 folder under `/data/glovebox/log/`.
