# Spike S2: security-policy events

These programs answer rows S2-1 to S2-7 of the testing doc: which denials libsecpolev reports, how late events arrive, what the drop counter does and what each event carries. sentryd's and canaryd's QNX sides are written against the answers.

This branch is a spike (tab 0): it starts from `main`, is never merged, and its findings go into the plan.

| File | What |
| --- | --- |
| `s2reader.c` | Test reader. Starts libsecpolev and prints every event with all its fields, its delay and the drop counter |
| `s2probe.c` | Test process. Each mode does one thing the policy allows or denies and prints what happened |
| `s2common.c`, `s2common.h` | Shared helpers: printing, number parsing, clock conversion |
| `s2.policy` | The seven spike types, the `gbs2` permission class and their rules |
| `s2learn.sh` | Stage 1: runs each type doing only what it is allowed to do |
| `s2.mk` | qcc build |

## Build

On the host, with the SDP environment loaded:

```sh
source ~/qnx800/qnxsdp-env.sh
cd spikes/S2-secpolev
make -f s2.mk            # gives build/x86_64/s2reader and build/x86_64/s2probe
```

If a QNX header refuses strict C11, run `make -f s2.mk STD=gnu11` and say so. If it stops on a warning, run `make -f s2.mk WERROR=0` and send the warning.

## The types

| Type | Allowed | Denied |
| --- | --- | --- |
| `s2reader_t` | the trace ability | |
| `s2trace_t` | the trace ability (runs tracelogger) | |
| `s2server_t` | attach `/dev/gbs2` | attach any other path |
| `s2client_t` | connect to `/dev/gbs2`, `gbs2:tick` | |
| `s2noperm_t` | connect to `/dev/gbs2` | `gbs2:tick` |
| `s2other_t` | | connect to `/dev/gbs2`, trace, clockset |
| `s2drop_t` | change its own abilities (`unlock`) | `prot_exec` once it drops it |

A typed process has only what the policy gives it, so each type also needs what any program needs to start. Stage 1 learns that; stage 2 runs the checks.

## How to read a result

A typed process also makes allowed events of its own, for example when it starts. So an event counts as the answer to a check only when all of these hold:

- `denied=1`, unless the check says otherwise.
- Its `pid` is the pid the probe printed on its own line.
- Its `mono_us` is at or just after the probe's `t_us`. Both are CLOCK_MONOTONIC microseconds; the gap is the event's delay, at most about the flush interval.
- For an ability event, the `ability=` name is the one the check names.

## Stage 1: learn what the types need (open-mode image)

secpolgenerate records only what stage 1 does, and stage 2 gets nothing more. So stage 1 repeats every step stage 2 uses. Run every target command as root, in the same kind of session in both stages (the QEMU console, or ssh as root).

1. Rebuild the QEMU image with policy generation and the spike policy. Keep every option you used before and add:

   ```sh
   mkqnximage --secpol=open --policy=s2.policy
   ```

2. Boot it. Copy `build/x86_64/s2reader`, `build/x86_64/s2probe` and `s2learn.sh` to `/tmp` on the target with scp, as in round 1. Then on the target:

   ```sh
   mkdir -p /data/s2 && cp /tmp/s2reader /tmp/s2probe /tmp/s2learn.sh /data/s2/
   cd /data/s2
   echo secret > secret && chmod 600 secret
   echo public > public && chmod 644 public
   ```

3. Run `sh s2learn.sh`. Check its output:
   - three `TICK ... result=ok`,
   - four `NOOP`,
   - four `OPEN ... result=ok`,
   - `LOAD done`,
   - and, from `learn-reader.txt`, `INIT result=ok`.

   Any `result=fail`, `denied` or `refused` line means the learning is incomplete: stop and send the whole output.

   tracelogger runs last, because it may stop secpolgenerate from recording. If it printed that the trace system is busy, its own needs were not learned. Then expect S2-4 to fail in stage 2, and record S2-4 as "not tested", not as an answer.

4. Copy the rules secpolgenerate wrote off the target (sftp, as the QNX 8.0 page *Secpol and policy options* shows):

   ```sh
   sftp> get /dev/secpolgenerate/policy gen.txt
   ```

5. Check that `gen.txt` grants none of the denials the tests need: `grep -n s2 gen.txt`. Delete any rule that gives `s2other_t` trace, clockset or a connect to `s2server_t`, gives `s2noperm_t` `gbs2 tick`, or gives `s2server_t` an attach other than `/dev/gbs2`. Say which lines you deleted, if any.

## Stage 2: run the checks (secure image)

1. Rebuild with the spike policy and the learned rules, keeping your other options:

   ```sh
   cat s2.policy gen.txt > s2-full.txt
   mkqnximage --secpol=secure --policy=s2-full.txt
   ```

   If the compile reports a type declared twice, delete the second declaration and rebuild. Send any other compile error as printed.

2. Boot, then repeat stage 1 step 2 (the files may be gone after the rebuild). Do not run `s2learn.sh` again.

3. `ls /dev/secpolgenerate` must say it does not exist. If it exists, secpolgenerate is running: the drop count then always reads 0 and S2-6 cannot be answered. Say so.

4. Each check starts the reader in the background, writing to `S2-n.txt`, runs the probe, then stops the reader with `slay -f s2reader` (it prints `END` and `SUM` as it stops) and shows the file. Send every `S2-n.txt` and the probe lines printed on screen.

5. Start the server and leave it running:

   ```sh
   on -T s2server_t ./s2probe serve &
   ```

   It prints `SERVE result=ok pid=<n> ... otype=<n> otype_hex=0x<n>`. Note both values.

### S2-1: custom-permission checks

```sh
on -T s2reader_t ./s2reader -k custom > S2-1.txt 2>&1 &
sleep 1
on -T s2client_t ./s2probe tick 3 200     # TICK result=ok, three times
on -T s2noperm_t ./s2probe tick 3 200     # TICK result=refused errno=EPERM(1)
sleep 1; slay -f s2reader; sleep 1; cat S2-1.txt
```

The server prints a `CHECK ... client_pid=<n> result=allowed|denied` line for each tick. Answer:
- Do `EV ... kind=custom` lines appear for the allowed checks, for the denied ones, for both, or for neither?
- Is the event's `pid` the server's or the client's?

Paste one line of each and the `SUM` line. `SUM` counts every kind, so a check reported as another kind still shows there.

### S2-2: channel-connect denials

```sh
on -T s2reader_t ./s2reader -t s2other_t -D > S2-2.txt 2>&1 &
sleep 1
on -T s2other_t ./s2probe tick 1 0        # OPEN pid=<n> ... result=denied
sleep 1; slay -f s2reader; sleep 1; cat S2-2.txt
```

Look for an `EV` line with the probe's pid (see "How to read a result"). It will most likely be `ability="channel_connect"` with `start` and `end` equal to the server's `otype_hex`. Answer: yes or no, and paste the line.

### S2-3: POSIX permission denials

```sh
on -T s2reader_t ./s2reader -t s2other_t -D > S2-3.txt 2>&1 &
sleep 1
on -u 100:100 -T s2other_t ./s2probe open /data/s2/public    # control: must be result=ok
on -u 100:100 -T s2other_t ./s2probe open /data/s2/secret    # result=denied errno=EACCES(13)
sleep 1; slay -f s2reader; sleep 1; cat S2-3.txt
```

The check holds only when the control open succeeds and the secret open fails with `EACCES`. Any other result is a setup problem: send it and leave the row open. Answer: yes or no (an `EV` line with the second probe's pid), and paste the line.

### S2-4: tracelogger

tracelogger runs as `s2trace_t` and writes to `/data/s2/s2-4.kev`. With `-s 20` it should stop after 20 s; the `pidin` lines check that.

1. tracelogger first:

   ```sh
   on -T s2trace_t tracelogger -s 20 -f /data/s2/s2-4.kev &
   sleep 2; pidin | grep tracelogger         # must show it running
   on -T s2reader_t ./s2reader -d 8 > S2-4a.txt 2>&1 &
   sleep 1; on -T s2other_t ./s2probe clock 5 200
   sleep 8; pidin | grep tracelogger; cat S2-4a.txt
   ```

   Record whether tracelogger was still running at both `pidin` lines, and whether the reader printed `INIT result=fail ... EBUSY` or started but showed no `EV` lines. If tracelogger did not start, send its message: that is not an answer to the row.

2. The reader first. Wait until the first tracelogger has stopped (`pidin | grep tracelogger` shows nothing):

   ```sh
   on -T s2reader_t ./s2reader -t s2other_t -D > S2-4b.txt 2>&1 &
   sleep 1; on -T s2other_t ./s2probe clock 3 200          # events arrive
   on -T s2trace_t tracelogger -s 20 -f /data/s2/s2-4.kev &
   sleep 2; pidin | grep tracelogger
   on -T s2other_t ./s2probe clock 3 200                   # do events still arrive?
   sleep 20; pidin | grep tracelogger                      # tracelogger has stopped
   on -T s2other_t ./s2probe clock 3 200                   # do they come back?
   sleep 1; slay -f s2reader; sleep 1; cat S2-4b.txt
   rm /data/s2/s2-4.kev
   ```

   Record whether tracelogger started or failed, and which of the three `clock` runs have `EV` lines. Also note whether the reader printed `END` or `ERROR` before the `slay`.

### S2-5: delay under load

Each reader run stops on its own after 20 clockset denials and prints `LAT n=20`. The delay runs from the event's kernel timestamp to its arrival in the reader. The median is the mean of the two middle values.

```sh
on -T s2other_t ./s2probe load 4 120 &
on -T s2reader_t ./s2reader -t s2other_t -D -a clockset -l 20 -q -f 100 > S2-5a.txt 2>&1 &
sleep 1; on -T s2other_t ./s2probe clock 20 200
sleep 1; slay -f s2reader; sleep 1; cat S2-5a.txt
on -T s2reader_t ./s2reader -t s2other_t -D -a clockset -l 20 -q -f 0 -F 20 > S2-5b.txt 2>&1 &
sleep 1; on -T s2other_t ./s2probe clock 20 200
sleep 1; slay -f s2reader; sleep 1; cat S2-5b.txt
```

`-f 100` lets libsecpolev flush on its own every 100 ms. `-f 0 -F 20` has the reader flush every 20 ms instead, as sentryd could on each tick. The `slay` only matters if a run stopped short; then `LAT n=` is below 20, which must be reported as such.

`-a clockset` assumes libsecpolev names the ability exactly `clockset`. If a run shows `LAT n=0`, the name differs: run `on -T s2reader_t ./s2reader -t s2other_t -D -n 1` with one `clock 1 0`, read the `ability=` name from its `EV` line, and use that name with `-a`. The same applies to `SUM shown=0` in S2-6.

Answer: both `LAT` lines, the guest's CPU count, and whether KVM was on. The plan needs the worst delay under 125 ms.

#### S2-5e: flush right after each check (sentryd's setting)

sentryd calls `secpolev_flush()` right after the permission check that makes each canary event, on top of libsecpolev's own periodic flush. To copy that, `s2reader -S` flushes each time it gets SIGUSR1, and `s2probe clock` takes the reader's pid as a third argument and sends it SIGUSR1 right after each denied change. The signal adds a step that sentryd doesn't have, so this slightly overstates sentryd's delay.

```sh
on -T s2reader_t ./s2reader -b 16 -f 50 -S -t s2other_t -D -a clockset -l 100 -q > S2-5e.txt 2>&1 &
sleep 1; RP=$(sed -n 's/^INIT result=ok pid=\([0-9]*\).*/\1/p' S2-5e.txt)
on -T s2other_t ./s2probe clock 100 200 $RP
sleep 1; slay -f s2reader; sleep 1; cat S2-5e.txt
```

After `LAT`, the reader prints two more lines:
- `WORST`: the five slowest events, each with its place in the run (#1 is the first), and how many took over 150 ms.
- `STEADY`: the slowest event from #4 on (`max_ms`), and the slowest of the first three (`startup_max_ms`).

The first events after the reader starts are slower when it also flushes on each check. sentryd starts BLIND, so its first events only have to meet the start-up deadline, 2P + grace (1.3 s at P = 500 ms). The rest must meet the canary grace, 3P/5 (300 ms).

Without `-S`, and without the pid argument, both programs behave as before.

### S2-6: drop counter

The count is of lost event fragments, not whole events. So compare it with what was sent and what arrived.

1. Wait until the S2-5 load has printed `LOAD done`. Then the normal event rate, with nothing else running: `on -T s2reader_t ./s2reader -q -d 30 > S2-6a.txt 2>&1`, then `cat S2-6a.txt`. Paste its `SUM` line.

2. Smallest buffers and a flood:

   ```sh
   on -T s2reader_t ./s2reader -b 2 -f 1000 -q -t s2other_t -D -a clockset > S2-6b.txt 2>&1 &
   sleep 1
   on -T s2other_t ./s2probe clock 200000 0 &
   on -T s2other_t ./s2probe clock 200000 0 &
   on -T s2other_t ./s2probe clock 200000 0
   ```

   Wait until all three `CLOCK done ... refused=` lines have printed, then `sleep 2; slay -f s2reader; sleep 1; cat S2-6b.txt`. `DROPS` lines show each change of the count. If there are none, repeat with more floods side by side.

3. The same reader again, into a new file:

   ```sh
   on -T s2reader_t ./s2reader -b 2 -f 1000 -q -t s2other_t -D -a clockset > S2-6c.txt 2>&1 &
   sleep 1; on -T s2other_t ./s2probe clock 1 0
   sleep 2; slay -f s2reader; sleep 1; cat S2-6c.txt
   ```

Answer, from step 2:
- denials sent (the three `refused=` added up),
- denials received (`SUM shown=`),
- the drop count (`dropped_last` minus `dropped_at_init`).

And from step 3: did `INIT ... dropped=` start from 0, or carry on from step 2?

### S2-7: what each event carries

```sh
on -T s2reader_t ./s2reader > S2-7.txt 2>&1 &
sleep 1
on -T s2other_t ./s2probe trace                          # TRACE pid=<n> ... result=refused
on -T s2drop_t ./s2probe prot_exec /data/s2/s2probe      # before and after dropping prot_exec
on -T s2other_t ./s2probe clock 1 0
slay -f s2probe; sleep 1                                 # stop the server ...
on -T s2server_t ./s2probe serve &                       # ... and start it again: an allowed attach
sleep 1
on -T s2server_t ./s2probe serve /dev/gbs2x              # no rule: SERVE result=fail ... EACCES
sleep 1; slay -f s2reader; sleep 1
```

The file holds every event on the system, so find each by the pid its probe printed: `grep -n 'pid=<n> ' S2-7.txt`. Paste one `EV` line for each:

| Event | Counts only if |
| --- | --- |
| trace denial | `ability="trace"` and `denied=1`. The probe's `EPERM` alone does not show that the ability was tested; only the reader's line does |
| `prot_exec` allowed | the `before_drop` mapping's line |
| `prot_exec` denied | the probe printed `PROT_EXEC step=after_drop result=refused` and `DROP ... result=ok`. With `result=no_effect` or `refused`, mark it "not tested" and say which |
| clockset denial | `ability="clockset"`, `denied=1` |
| attach allowed | `kind=attach`, path `/dev/gbs2`, from the restarted server's pid |
| attach denied | `kind=attach`, path `/dev/gbs2x` (find it with `grep gbs2x S2-7.txt`), `path_status=no_rule` or another status: paste it as it is |

Take the custom-permission and connect lines from `S2-1.txt` and `S2-2.txt`. Path-link events are not tested: mark them "not tested".

`untrusted_exec` needs an image built with `--pathtrust=yes`, which these images are not. Mark it "not tested (no pathtrust)" unless you rebuild with it. QNX's own example of the denial is `on -A deny,all,inherit,untrusted_exec ksh`, then running a program copied to `/data`.

## Output lines

| Line | From | Meaning |
| --- | --- | --- |
| `INIT result=ok pid= mono_us= ... dropped=<n>` | reader | Monitoring started; the drop count at the start |
| `INIT result=fail step=secpolev_init errno=<e>` | reader | `EPERM`: the type lacks trace. `EBUSY`: the trace system is busy |
| `EV n= mono_us= kind= denied= flags= pid= proc= ptype= ts_cycles= delay_us= ... dropped=` | reader | One event. `kind` is ability, attach, link, custom or other; the fields after `delay_us` depend on it. `ts_cycles` is the event's own timestamp in ClockCycles |
| `DROPS count= was= at_event=` | reader | The drop count changed (shown even with `-q` and filters) |
| `SUM ...` | reader | Totals by kind before filtering, denied events, shown events, and the drop count at start and end |
| `LAT n= wanted= min_ms= median_ms= max_ms=` | reader | Delays of the denied events shown |
| `END expected=1` | reader | Stopped by `slay`, Ctrl-C or a limit. `expected=0` means libsecpolev ended on its own |
| `SERVE`, `CHECK` | probe serve | The server started; one permission check and its result |
| `OPEN`, `TICK`, `TRACE`, `CLOCK`, `PROT_EXEC`, `DROP`, `SPAWN`, `LOAD`, `NOOP` | probe | What the mode did and whether it was allowed |

Reader options:

| Option | Effect |
| --- | --- |
| `-b n` | kernel buffers per CPU (at least 2) |
| `-f ms` | libsecpolev's own flush interval |
| `-F ms` | flush from the reader every ms |
| `-t type` | only events from this process type |
| `-p pid` | only events from this pid |
| `-a name` | only ability events with this name |
| `-k kind` | only this kind (repeatable) |
| `-D` | only denied events |
| `-q` | no `EV` lines |
| `-n n` | stop after this many shown events |
| `-d s` | stop after this many seconds |
| `-l n` | stop after this many delay samples |

A `SERVE result=fail` names the step. `secpol_get_permission` means no policy is loaded, or it has no `gbs2` class. `resmgr_attach` with `EACCES` means no attach rule for the path; with `EPERM` it means a missing ability that stage 1 should have learned.
