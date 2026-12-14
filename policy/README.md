# Glovebox security policy (tab 5)

| File | What | In which image |
| --- | --- | --- |
| `glovebox.secpol` | Hand-written: types, custom classes, each server path's channel type, who may connect to which channel, who holds which custom permission, sentryd's trace grants | all |
| `glovebox-learned.secpol` | What secpolgenerate learned in stage 1, after the review below | all |
| `glovebox-test-launch.secpol` | Lets the root shell start the Glovebox types with `on -T`; the `test_t` type itself and all its rules (so the release policy has no such type), and the named-FIFO rules the unit tests need | **test images only** |
| `sentry_baseline.conf` | sentryd's expected types (`-b`) | all |
| `learn.sh` | Stage 1 run, on the target, in three phases (`provision`, `run`, `after`) with a reboot after the first two: the SLM-started stack through every scenario step, a handover and gbmaint's erase, SLM restarts, the attack apps | — |
| `learn-host.sh` | Drives `learn.sh` from the host: copies it over, runs the phases, reboots, collects `/dev/secpolgenerate/policy` after each phase | — |
| `learn-tests.sh` | The 14 target unit tests as `test_t`: stage 1 for `test_t`, and step 3 of the testing doc on a secure test image | — |

## How it is built

1. **Stage 1 (P1), open mode.** Put the image configuration in place (`image/apply.sh <guest folder> test`, see `image/README.md`): SLM starts every service under its type and user, and the binaries are in the boot image. Then build with this policy alone:
   ```sh
   mkqnximage --type=qemu --slm=yes --pathtrust=yes --secure-data=nosuid --secpol=open --policy=$PWD/glovebox.secpol --clean --noprompt
   ```
   The vault disk goes at `/dev/hd1` (256 MB) and the keystore disk at `/dev/hd2` (1 MB, raw). Start the guest and run `policy/learn-host.sh <guest folder> <out folder> <target test folder>` on the host. It provisions the disks (erasing both), reboots, runs the scenario steps and the handover, reboots again so gbmaint runs, runs the rest and the attack apps, then the 14 unit tests as `test_t`. secpolgenerate keeps its state across the reboots (`/data/var/secpol/saved-state`), so the last `policy-*.secpol` copy holds everything.
2. **Review.** Copy `/dev/secpolgenerate/policy` off the target. Remove any rule that tab 5 doesn't list (see "Review" below), then save the result as `glovebox-learned.secpol`.
3. **Stage 2 (P2), secure mode.**
   ```sh
   cat glovebox.secpol glovebox-learned.secpol glovebox-test-launch.secpol > glovebox-test-full.secpol
   mkqnximage --secpol=secure --policy=$PWD/glovebox-test-full.secpol --clean
   ```
   For a release image, leave out `glovebox-test-launch.secpol` and use `image/apply.sh <guest folder> release`. Then run `learn-host.sh` again: every benign step must work and every attack must be refused. `pidin -f a_n` must show a type for every process except `procnto`. auditd's log must show no denial for a Glovebox service type.

Any later change to these files needs a PR reviewed by two tracks.

## Review (Dec 9)

Removed from what secpolgenerate learned:
- **`untrusted_app_t`:** everything except connecting to vaultd's data channel and to `random`. That covers malapp's fake attach of `/dev/vault/nav`, its raw read of the keystore disk (`channel_connect:devb_t`) and its read of `vault:contacts_read`, plus tracegrab's `trace`, flooder's `clockset`, and `pathspace`. These are the refusals S3, S5 and S6 must show.
- **Every `channel_connect` to `auditd_t`, `vaultd_t`, `keyd_t` or `sentryd_t`:** they were learned against the server's process type. Each server path has its own channel type here, and `glovebox.secpol`'s channel rules decide those connects. secpolcompile refuses both forms together.
- **The root shell's `settypeid` and `gain_priv` over the Glovebox types:** moved to `glovebox-test-launch.secpol`.
- **The diagnostic probe's attach of `/dev/typeprobe`:** this was a test program, not part of Glovebox.

Added: `type default;`. The learned rules use that type without declaring it.

## Review (Dec 10, results11): SLM, non-root services
Stage 1 was run on the SLM image (image/README.md), with every service under its own user.
- **secpolgenerate did not keep its state over the reboots.** Each `/dev/secpolgenerate/policy` held only that boot's rules. For example, `phonesync_t` showed up after `run` but not after `after`. `glovebox-learned.secpol` is therefore the union of the four reads (`provision`, `run`, `after`, `tests`), and the review below was applied to the union. secpolgenerate saves its state (`-s`) only when it gets a SIGTERM, and `shutdown` doesn't give it one. `learn-host.sh` now stops it with SIGTERM and waits for the save before each reboot, so the next run keeps its state.
- **Type names in this image:** the platform types are `slogger2_t`, `ssh_t` and `devc_con_t`, not `slogger_t`, `sshd_t` and `devc_t`.

Removed, as in the Dec 9 review:
- **`untrusted_app_t`:** everything except `nonroot` and the connect to `random`.
- **Every `channel_connect` to a service process type.**
- **`test_t`, and `pipe`'s FIFO rules:** these are already in the test-launch file.

Moved or changed:
- **Root shell's `spawn_setuid`/`spawn_setgid` (114, 120 to 123), `signal:9,15` and `settypeid`:** these come from `on -u` and learn.sh's kills, so they now live in `glovebox-test-launch.secpol`. That file also grants `spawn_setuid`/`spawn_setgid` 110 to 113 (auditd, vaultd, keyd, canaryd), added by hand on Dec 13 so the demo's S7 can run the spoofprobe attack client as keyd at keyd's own UID; the release image leaves the whole file out.
- **SLM's connects to `auditd_t`, `vaultd_t`, `keyd_t` and `sentryd_t`:** these come from its `waitfor` on `/dev/audit`, `/dev/vault/admin`, `/dev/keyd` and `/dev/sentry/status`. They are now a channel rule in `glovebox.secpol`.
- **sentryd's `trace`:** it now holds `nonroot` in `glovebox.secpol`. The old grant held only for root.
- **sentryd's `xprocess_query`:** it covers root (0), the platform UIDs, the services (110 to 114) and every app UID (120 to 123). Stage 1 saw only 122 and 123. The rule today is `xprocess_query:0,15,20-22,24-25,29-30,33-34,37-38,43-44,48,110-114,120-123`; UID 15 was added on Dec 12 (see the end of this file).
  - Its `signal` is `9,23,25`: SIGKILL for the L3 kill, SIGSTOP and SIGCONT for L2's pause and resume (QNX numbers, `<signal.h>`). This ability is limited by signal number, not by the target's UID.
  - It also holds `channel_connect:devb_t`, learned in stage 1: its state folder (`-s /data/glovebox/st-sentry`) is on the filesystem the disk driver serves.
- **The root shell's `gain_priv` over the custom permissions:** removed. secpolcompile now warns that it is unneeded.

Added:
- **`vfs/mount-blk` for the root shell.** `gb-provision.sh` unmounts the vault and runs `mkqnx6fs`, which both need it. On the first secure run the unmount was refused. Stage 1 never learned this grant because the vault wasn't mounted when it provisioned: gbmaint had stopped on the previous run's ERASE_PENDING keystore, so gb-mount never ran.

- **`mem_lock`, `signal` and `reboot` for the root shell,** for `shutdown -S reboot`: the reboot after `gb-provision.sh` and after a handover. Stage 1 can't learn these, because shutdown is the last thing a boot does, after secpolgenerate has stopped. On the first secure run the reboot was refused ("Unable to lock process address space"). The next phase then ran on the same boot, with the vault unmounted by `gb-provision.sh`, and vaultd refused to start on the unencrypted mountpoint (`GB_ECRYPTO`). `signal` covers learn.sh's kills too, so the test-launch file no longer grants it. `learn-host.sh` now stops when a reboot doesn't happen.

Kept:
- **`untrusted_exec` for the platform daemons that run from `/system/bin`** (`dhcpcd`, `dumper`, `io-sock`, `io-usb-otg`, `mqueue`, `pipe`, `qconn`, `random`, `devc-pty`), as well as the login shell and sshd. Pathtrust trusts only the boot image, so without it they don't start. No Glovebox type has it.
- **`dumper`'s `xprocess_query` and `xprocess_mem_read`:** only for UID 123, from crasher's core dump. It may not read the services' memory, so a crashed keyd leaves no key in a core file.

## Relearn (Dec 10, results12)
Stage 1 was run again after the sentryd, SLM and `gbctl audit-key` changes.
- **secpolgenerate kept its state this time.** `learn-host.sh` stops it with SIGTERM, which is when it saves, then syncs and power-cycles the guest. A plain `shutdown` hangs on the open image once secpolgenerate has stopped. The state file grew from 7,263 to 8,505 bytes across the boots, so the last read (`policy-tests`) holds everything.
- **The review was scripted** for this relearn: the reads of each boot were joined into one, then the Dec 10 review below was applied to that read and `glovebox-learned.secpol` written whole. It also kept `pipe`'s `signal:13` while leaving its FIFO grant to the test-launch file, and added `shutdown`'s grant. The two helper scripts were Python, so they are not part of the submission (the code is C and `sh` only); the file they wrote is.
- **Hand edits after the review**, the only differences between that output and `glovebox-learned.secpol`:
  - auditd's `xprocess_query` gained 112, keyd's UID: keyd sends auditd records too, like vaultd (111), sentryd (114) and the UI (122), already in the list.
  - qconn's rules, and SLM's right to start qconn and the crash dumper (`settypeid` and `channel_connect` to `qconn_t` and `dumper_t`), moved to `glovebox-test-launch.secpol`, so the release image grants `qconn_t` nothing and its SLM may start neither.
  - sentryd's `signal` is `9,23,25` (SIGKILL for L3, SIGSTOP and SIGCONT for L2), not `9` alone.
  - The platform servers (devb-eide, slogger2, io-sock, devc-ser8250, devc-pty, pci-server, random, pipe, mqueue, io-usb-otg, fsevmgr, dumper; qconn in the test-launch file) get `nonroot priority:20-40`, and slm `noinherit priority:20-30`, added at the end of the file. procnto runs with `-P 20s` (`image/apply.sh`): slm, io-sock, devb-eide and devc-ser8250 have threads above 19 of their own (30, 21, 21, 24, measured without the cap), and a server runs at its client's priority (priority inheritance), up to 40 for sentryd. Stage 1, run without that cap, could not see that any of them need it.
- **Changes from results11:**
  - auditd's `xprocess_query` now includes 122, so it can answer `gbctl audit-key` from the UI.
  - The root shell's `vfs/mount-blk` is now learned, because the vault was mounted when stage 1 provisioned.
  - The root shell connects to more platform servers.
  - qconn gets `xprocess_mem_read:0,29`, `xprocess_debug:29` and `untrusted_exec`. qconn is test-only, so these live in `glovebox-test-launch.secpol`; the release image leaves that file out and never starts qconn, so it grants `qconn_t` nothing.

## test_t and named FIFOs (Dec 9, results9)

Stage 1 was run again with `learn-tests.sh` after `learn.sh`. Once the review above was applied, the service rules came out as in `glovebox-learned.secpol`, which is unchanged. A few rules this run didn't use were kept (for example `pipe_t`'s `signal:13`). The new rules all went into `glovebox-test-launch.secpol`:
- **`test_t`:** `channel_connect` to `devb_t`, `random_t` and `pipe_t`. That is all the 12 unit tests of that run needed on a secure image (there are 14 target suites now; `learn-tests.sh` runs them).
- **Named FIFOs:** `test_store` makes one in its `mkdtemp` folder. A FIFO on disk is served by `pipe`, which runs as a non-root user (`pipe_t__run`). To open the FIFO it must reach the filesystem (`channel_connect:devb_t`) and search the test's 0700 folder (`iofunc/exec`).
  - secpolgenerate printed `iofunc/exec` only in `/dev/secpolgenerate/errors`, not in its policy.
  - Each block needs `nonroot`, or the grants hold only for root.
  - `pipe_t` must hold whatever `pipe_t__run` holds, or secpolcompile refuses its `settypeid`.

  No Glovebox service uses a named FIFO, so the release image leaves these rules out, and FIFOs stay refused there.

On the secure image, `secpolmonitor` (run with `on -T sentryd_t`, because only `sentryd_t` holds `trace`) names a refused ability, for example `type pipe_t__run lacks ability CHANNEL_CONNECT(20) (devb_t) as non-root`.

## Notes

- **sentryd's trace grants:** `trace`, `public_channel`, and the attach of `/dev/name/local/_tracelog` are hand-written, because stage 1 can't learn them (spike S2). Once one of a type's attach rules names a channel type, all of its attach rules must (secpolcompile), so the tracelog path gets `sentry_trace_ch_t`.
- **Classes the code doesn't check:** the `vault_admin` and `audit` classes are in tab 5, but the code decides those commands from the caller's type name (`lib/gbrm`), not with `secpol_check_permission()`.
- **Start order:** start canaryd before sentryd. sentryd raises R13 and orders an L4 lockdown if no canary event arrives within 2P + grace (1.3 s) of libsecpolev starting. Until `/dev/sentry/canary` exists, canaryd's sends just fail.
- **The supervisor is SLM (`slm_t`).** The plan's `supervisor_t` is mkqnximage's SLM in its own type, so `glovebox.secpol` grants `slm_t` the `settypeid` it needs (secpolcompile finds no `gain_priv` is needed) for the Glovebox service types and `gbmaint_t`, and nothing more. No `default_spawn_type` is needed: every component names its type, and what SLM's scripts start stays `slm_t`.
- **Not written yet:** the tab 9 types (`diagd_t`, `diag_trace_t`, `ota_t`, app slots).
- **Non-root services (Dec 10):** from this run on, every service runs as its own user (`image/README.md`). The abilities that this needs (`pathspace` for attaching paths, and for sentryd `signal` and `xprocess_query`) come from stage 1, which now runs them that way. sentryd needs no `priority` ability: its FIFO 30 to 40 threads run at those priorities without one (`pidin` shows `40f` and `30f`). Its `signal` is now `9,23,25` (L3, and L2's SIGSTOP and SIGCONT), and its `xprocess_query` covers the UIDs listed in the Dec 10 review above.
- **Review additions for this run:** `untrusted_exec` (pathtrust): keep it only for types that must run something from outside the boot image (the login shell and sshd). `test_t` does not hold it: the login shell that execs the suites from `/data` with `on -T test_t` supplies it. Never keep it for `untrusted_app_t` or a Glovebox type, because their binaries are in the IFS.
- **QNX 8.0 fixes in the code:** the first learn and check runs (Dec 8) found six places where QNX 8.0 behaves differently from what the code assumed, and used binaries patched outside the repository. All six fixes are in the code now. None of them changes what a process may do, so the rules learned then still held.

## sshd's user (Dec 12)

The demo's audit log showed sentryd refused `xprocess_query` once (R01, MEDIUM). Polling `/proc` on the guest while new ssh logins started showed processes of UID 15 (`sshd`, OpenSSH's privilege-separation user), which exist only while a login is set up. sentryd looks at each new process, and UID 15 was not in its list, so `15` was added to sentryd's `xprocess_query`.

The next run's log no longer had that denial, but it had one for auditd, also `xprocess_query` (R01, MEDIUM), right after keyd connected to it. auditd reads each client's program name from `/proc/<pid>/exefile`, and its clients are vaultd, keyd, sentryd and the UI (`lib/gbrm/gbrm_acl.c`). Stage 1 learned 111, 114 and 122 but not keyd's 112, so `112` was added. Nothing failed without it: the records name the program from the report itself. Both images were rebuilt with both changes.

