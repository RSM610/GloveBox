# Glovebox security policy (tab 5)

| File | What | In which image |
| --- | --- | --- |
| `glovebox.secpol` | Hand-written: types, custom classes, each server path's channel type, who may connect to which channel, who holds which custom permission, sentryd's trace grants | all |
| `glovebox-learned.secpol` | What secpolgenerate learned in stage 1, after the review below | all |
| `glovebox-test-launch.secpol` | Lets the root shell start the Glovebox types with `on -T`; `test_t`'s rules and the named-FIFO rules the unit tests need | **test images only** |
| `sentry_baseline.conf` | sentryd's expected types (`-b`) | all |
| `learn.sh` | Stage 1 run: every service and scenario step, as root on the target | — |
| `learn-tests.sh` | The 12 target unit tests as `test_t`: stage 1 for `test_t`, and step 3 of the testing doc on a secure test image | — |

## How it is built

1. **Stage 1 (P1), open mode.** Build the image with this policy alone:
   ```sh
   mkqnximage --secpol=open --policy=$PWD/glovebox.secpol --clean   # keep your other options
   ```
   Put the five servers, `gbctl`, the apps and `sentry_baseline.conf` in `/data/gb` (servers and apps in `/data/gb/bin`). The vault disk goes at `/dev/hd1` (QNX6, 256 MB) and the keystore disk at `/dev/hd2` (1 MB, raw). Run `sh /data/gb/learn.sh`, which erases both disks.
   Then put the 12 target unit tests and `learn-tests.sh` in one folder (`/data/gb/tests`), stop the services (`slay -f keyd vaultd canaryd sentryd auditd`) and run `sh /data/gb/tests/learn-tests.sh`, so `test_t` is learned too.
2. **Review.** Copy `/dev/secpolgenerate/policy` off the target. Remove any rule that tab 5 doesn't list (see "Review" below), then save the result as `glovebox-learned.secpol`.
3. **Stage 2 (P2), secure mode.**
   ```sh
   cat glovebox.secpol glovebox-learned.secpol glovebox-test-launch.secpol > glovebox-test-full.secpol
   mkqnximage --secpol=secure --policy=$PWD/glovebox-test-full.secpol --clean
   ```
   For a release image, leave out `glovebox-test-launch.secpol`. Then run `learn.sh` again: every benign step must work and every attack must be refused. `pidin -f a_n` must show a type for every process except `procnto`. auditd's log must show no denial for a Glovebox service type.

Any later change to these files needs a PR reviewed by two tracks.

## Review (Dec 9)

Removed from what secpolgenerate learned:
- **`untrusted_app_t`:** everything except connecting to vaultd's data channel and to `random`. That covers malapp's fake attach of `/dev/vault/nav`, its raw read of the keystore disk (`channel_connect:devb_t`) and its read of `vault:contacts_read`, plus tracegrab's `trace`, flooder's `clockset`, and `pathspace`. These are the refusals S3, S5 and S6 must show.
- **Every `channel_connect` to `auditd_t`, `vaultd_t`, `keyd_t` or `sentryd_t`:** they were learned against the server's process type. Each server path has its own channel type here, and `glovebox.secpol`'s channel rules decide those connects. secpolcompile refuses both forms together.
- **The root shell's `settypeid` and `gain_priv` over the Glovebox types:** moved to `glovebox-test-launch.secpol`.
- **The diagnostic probe's attach of `/dev/typeprobe`:** this was a test program, not part of Glovebox.

Added: `type default;`. The learned rules use that type without declaring it.

## test_t and named FIFOs (Dec 9, results9)

Stage 1 was run again with `learn-tests.sh` after `learn.sh`. Once the review above was applied, the service rules came out as in `glovebox-learned.secpol`, which is unchanged. A few rules this run didn't use were kept (for example `pipe_t`'s `signal:13`). The new rules all went into `glovebox-test-launch.secpol`:
- **`test_t`:** `channel_connect` to `devb_t`, `random_t` and `pipe_t`. That is all the 12 unit tests need on a secure image.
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
- **Not written yet:** `supervisor_t` (the SLM launcher) and its `default_spawn_type` rules, the tab 9 types (`diagd_t`, `diag_trace_t`, `ota_t`, app slots) and `gbmaint_t`.
- **Services run as root in these runs:** they are started as root here. With their own non-root users, priorities and signals may need abilities that this run didn't learn (tab 5 lists `priority` and `signal` for sentryd_t). Learn again once the users exist.
- **QNX 8.0 fixes needed in the code:** the learn and check runs used binaries with six fixes, listed in the run report (`results7/policy/REPORT.md`). Without them the stack doesn't run on QNX. None of the fixes changes what a process may do, so the learned rules still hold once they are in the code.
