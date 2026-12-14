# sentryd (M8 core, M9 health)

The rule engine, response ladder and self-monitoring of the intrusion sentry. Paths `/dev/sentry/status`, `/dev/sentry/report`, `/dev/sentry/canary`. Rules and ladder: tab 6. Threads and inputs: tab 4. Interface: tab 3 v1.

| File | What |
| --- | --- |
| `sentryd.h`, `sentryd_core.c` | M8: rules R01-R07 and R09-R12, the response ladder, the record cap, the queue for auditd outages, the baseline file parser |
| `sentryd_health.c` | M9: health states, R13, R14, recovery, gap reconstruction, VAULT_HEARTBEAT, SENTRY_STATUS / SENTRY_REPORT / SENTRY_CANARY_TICK (step 6) |
| `sentryd_int.h` | Helpers the two files share; not an interface |
| `sentryd_glue.h`, `sentryd_glue.c` | The QNX side's parts that need no QNX: the devctl serve path, libsecpolev events to core inputs, event times, the pid table, the input queue, L2 stops, the boot counter, the baseline file, the command line (UT-M9-03) |
| `sentryd_main.c` | The QNX side (QNX only): threads, libsecpolev, procmgr pulses, snapshots, the resource manager, calls to auditd and vaultd, L2 and L3 |
| `sentryd.mk` | QNX build: `make -f svc/sentryd/sentryd.mk [ARCH=x86_64\|aarch64le]` |

The core sees only normalized inputs (`sentry_in_t`), introspection snapshots and the sentryd devctls. The QNX side (`sentryd_main.c`) turns libsecpolev events, procmgr create and death pulses, the libsecpolev drop counter and snapshots into these, and starts libsecpolev when the core asks. Spike S2 (round 2) showed that libsecpolev reports custom-permission checks (with the client's pid), channel-connect denials and POSIX denials, and that it names abilities `trace`, `prot_exec`, `clockset`, `channel_connect` and `iofunc/read`. The QNX side starts libsecpolev with 16 buffers and a 50 ms flush (`SENTRY_SECPOLEV_BUFFERS`, `SENTRY_SECPOLEV_FLUSH_MS`; tab 6), so an event reaches sentryd within the grace of 3P/5 (300 ms at P = 500 ms); S2 round 3 measured 92 to 277 ms. sentryd's policy needs `public_channel` and `allow_attach` of `/dev/name/local/_tracelog`, or libsecpolev can't start.

| Rule | Input | Severity | Response |
| --- | --- | --- | --- |
| R01 ability denied | ability, denied; or a devctl on sentryd's own paths refused at tab 3 step 3 or later, or by the canary's permission check; or a `glovebox_canary` tick check that was denied, came from another type than `canaryd_t` or was made on another object type than `sentryd_t` | MEDIUM | L1 |
| R02 trace grab | ability `trace` by any type but `sentryd_t`, denied or not | CRITICAL | L4 + L3 on the culprit |
| R03 path attach denied | path, denied | HIGH | L3 |
| R04 vault class denied | vaultd report `EV_VAULT_ACCESS_DENIED` not on the admin path | HIGH | L1 for an app in the baseline, L3 otherwise |
| R05 vault admin by non-keyd | the same report with an admin subtype (`VAULT_CREATE` to `VAULT_HEARTBEAT`) in `aux[0]` and `GB_PATH_VAULT_ADMIN` in `aux[1]`, from any type but `keyd_t` or `sentryd_t` | CRITICAL | L4 + L3 on the culprit |
| R06 unexpected process | create of a type not in the baseline (`start`, `app` or `service`) | MEDIUM | L1 |
| R07 exec from untrusted path | ability `untrusted_exec` or `prot_exec`, denied | HIGH | L3 |
| R09 component died | death of a `service` type; its fifth death within a minute, SLM's restart limit (`-R 5/min`), adds a `RESTART_LIMIT` record | HIGH; CRITICAL for the limit | L1 (SLM restarts it); L4 at the limit, since SLM leaves it stopped after one more |
| R10 probing burst | 5 denials from one process within 10 s (abilities, attaches, R04 and R05 reports) | HIGH | L3 |
| R11 event flood | one type above F events/s for 2 s in a row (`auditd_t` and `sentryd_t` are not counted: their rate follows the logging rate) | HIGH | L2 on that type's top emitter if it is an app type; any other type is named only (L1) |
| R12 drop gap | the drop counter changed | HIGH | L4, then (M9) every process started or ended in the gap, and L2 on the suspected flooder |
| R13 canary missed | no canary event for a period | MEDIUM at 1 (SUSPECT), CRITICAL at 2 (BLIND) | L1 and a libsecpolev flush, then L4 |
| R14 monitoring stopped | libsecpolev not running: `secpolev_init` failed (EBUSY: the trace is taken) or monitoring ended | CRITICAL | L4; `secpolev_init` retried every period |

**R03 and R07 on QNX (checked Dec 12, test image, with `secpolmonitor`):** neither fires, and both are unit-tested only. An app's attach of a path is refused for the `pathspace` ability before the path rule is checked. libsecpolev reports that refusal only as an ability denial, with no path, so R01 logs it (MEDIUM, `ability pathspace denied`) and R03 never sees a path event. In the demo runs that MEDIUM record is folded into a "records suppressed" line by the rate cap, so the saved log has none. The kernel emitted no `untrusted_exec` denial in any test: on the test image an app's `posix_spawn` of a dropped binary is allowed, and its shell's exec is refused for the disk-driver channel instead (`JUDGE.md`, "Limits").

Rules the code keeps:

- Each input fires at most one of R01-R07; R10 and R11 are counted on top. Inputs that fire nothing are logged at L0, except an ability that `auditd_t` or `sentryd_t` used and was allowed. Those are counted for R11 but not logged, because each record makes auditd identify its sender, and logging that use would log itself. On QNX that loop ran at up to 2,000 records a second (results11). Their denials are logged as for any type.
- R10 counts sentryd's own refused devctls with the other denials (`SENTRY_IN_REFUSED`). keyd and vaultd report their refusals to sentryd (tab 3); sentryd's own go straight to its rules.
- L2 and L3 act only on app processes (`untrusted_app_t` or an `app` type in the baseline), never on a service, a platform process, an unknown type or sentryd itself. A response that is not taken is logged as `EV_RESPONSE` saying so.
- L4 sends `VAULT_LOCKDOWN` before the alert is logged (so with event_seq 0), then logs the alert, an `EV_RESPONSE` naming the alert's seq, and L3 on the culprit. A lockdown vaultd does not take is retried on every tick, with the first reason.
- An L3 kill that fails locks the vaults: the attacking app is still running. A process that exited before the signal is logged as "L3 kill not needed: process already gone", with no lockdown; that needs `kill(pid, 0)` to say `ESRCH`, so a pid sentryd may not inspect still counts as a failed kill.
- vaultd refusals on the admin path from `keyd_t` or `sentryd_t` (a stale heartbeat, LOCKDOWN, a bad field) are logged as vaultd reported them and fire no rule.
- Every response is an `EV_RESPONSE` record with the ladder level in `aux[0]`.
- Records of MEDIUM or lower that sentryd makes from what it sees a process do are capped at 10 per process per second. The rest are counted and logged as one `EV_REPORT_DROPPED`. HIGH and CRITICAL are never capped. Reports forwarded from keyd and vaultd (enrolment, login, switch, denials) are never capped, because keyd and vaultd already bound them. When they shared the cap of the `gbctl` process they were about, every enrolment and login was lost (results12).
- When auditd cannot be reached, a record waits in a queue of 4,096 and later records queue behind it, so order is kept. A record auditd refuses (`GB_EINVAL`, `GB_EPERM`) is dropped, never retried, so it cannot block the queue. Records lost to a full queue, and refused ones, are each logged as one HIGH `EV_REPORT_DROPPED` on the next tick that finds the queue empty.
- The process table (64 entries) never quietly drops history that matters. An entry with denials inside the R10 window is kept. Only when every entry has such history does the oldest go, and a HIGH `EV_REPORT_DROPPED` names it. A count of suppressed records doesn't pin an entry: it is reported (the LOW "suppressed" record) before the entry is reused. Before this change, busy short-lived shell commands filled the table (results11: 146 drops). A dead process's entry is freed.
- An input stamped more than 5 s after the last tick counts as stamped at last tick + 5 s, so one bad timestamp cannot stop the clock.
- Reports from keyd and vaultd are forwarded under their own source (F-10); sentryd only sets the rule and, when a rule fires, the severity. A report must be a type auditd accepts for that source.
- A drop counter that goes back fires R12 too: within one monitoring session it can only grow.
- Every record passes the wire field checks before it is sent; tests also put each one through `gbrm_validate` as `AUDIT_APPEND`.
- `sentry_t` is large (the queue) and not thread-safe: the rules thread (T4) owns one static instance.

Baseline file (`policy/sentry_baseline.conf`, written with P1): one entry per line, `start <type>`, `app <type>` or `service <type>`, one space, `#` comment lines. Anything else, a duplicate, a type in two lists, `sentryd_t` or `untrusted_app_t` as a start or app type, or a file without a service is refused with its line number.

R04 and R05 read vaultd's reports: each carries the caller's pid and security type, the refused devctl in `aux[0]`, the path in `aux[1]` and the driver in `aux[2]` (filled by `lib/gbsvc`, see vaultd's README).

## Monitor health (M9, tab 4)

| State | Trigger | Next | Response |
| --- | --- | --- | --- |
| HEALTHY | 1 period without the canary event | SUSPECT | libsecpolev flushed, MEDIUM |
| SUSPECT | the canary event | HEALTHY | none |
| HEALTHY, SUSPECT | 2 periods without it (or a stall of 2 at once) | BLIND | CRITICAL, L4 |
| HEALTHY, SUSPECT | a third SUSPECT within 10 periods | BLIND | CRITICAL, L4 |
| GAP, BLIND | 2 periods without the canary event | BLIND | CRITICAL, L4, once per silence |
| any | the drop counter changed | GAP | R12 (once per gap) |
| any | libsecpolev not running | BLIND | CRITICAL, L4, restart every period |
| GAP, BLIND | 10 consecutive good periods, a fresh drop reading with no change, libsecpolev running | HEALTHY | logged; the vaults stay locked until a login |

The canary:

- What proves the trace alive is the canary's event coming back through libsecpolev (`SENTRY_IN_CANARY`, type `canaryd_t`), not the `SENTRY_CANARY_TICK` devctl: ticks can keep arriving while someone else holds the trace. Spike S2 showed that sentryd's own check of each tick is reported as an event, so that is the canary event; the core would also take a deliberately denied ability of canaryd's. The devctl's seq only feeds `SENTRY_STATUS` and the BLIND record ("canaryd is ticking, the trace is silent" or "canaryd is silent").
- A canary event is judged by its own time. One older than the last, older than P + 3P/5 before the last tick (buffered from before), or more than 2 P + 3P/5 after the last tick (a clock fault) proves nothing. Misses are measured on the tick's own clock, which no input's stamp can move.
- A period is missed once the last canary event is more than P + 3P/5 old (300 ms at P = 500 ms: canaryd's 10% jitter plus libsecpolev's delivery, measured at up to 277 ms in S2 round 3). BLIND comes at 2 P + 3P/5 after the last canary event when the QNX side sleeps to `sentry_next_wake()`; sleeping a whole period instead adds up to one more P. SR-08's "2 canary periods" is met as two consecutive missed periods; the extra 3P/5 is the jitter and delivery allowance.
- Recovery counts canary events at least 3/4 P apart, so 10 of them take at least 6.75 P, and needs a drop reading within the last period that found no change.
- sentryd starts as BLIND with no alert and must see 10 good periods before vaultd will take a login (vaultd leaves LOCKDOWN only on a HEALTHY heartbeat). If no canary event comes within 2 P + 3P/5 of a start or a libsecpolev restart, or the canary stops in GAP or BLIND, R13 is raised once for that silence.
- `SENTRY_CANARY_TICK`'s seq must rise (canaryd derives it from CLOCK_MONOTONIC, so it keeps rising across restarts); a repeated or older seq is refused and counted.

Gap reconstruction (R12, SR-09):

- The gap runs from the last drop-counter reading that found no change to the reading that found the change. While it is open (state GAP), further changes extend it: no new lockdown, at most one more EV_DROP_GAP a second, a new flooder check at most every 5 s. A reading while libsecpolev is down is a fault and is ignored.
- Process creates and deaths come from procmgr pulses, which do not go through the trace, so they survive the drops. The last 256 are kept with their own time. Each one inside the gap is listed as a HIGH R12 record, types the baseline does not expect first, at most 64 per gap; the rest are counted in one HIGH record. If the log had to overwrite an event from inside the gap, one HIGH record says the list is incomplete. A pulse that reaches the rules thread after the gap was listed is listed then.
- The first introspection snapshot after the gap is compared with the one before it; processes that appeared or went away and were not already listed are listed the same way, with their own budget of 64.
- A process is the same one only if pid and type both match.
- The flooder: every type with more than F events per second over the 2 whole seconds before the second the gap began in. Each is named (HIGH). For an app type, up to 8 of its busiest processes in that window get L2; a non-app type is named only. Below the limit nobody is throttled: a busy app is not a flooder.
- No process gets L2 twice within 5 s (one L2 stop), whether R11 or R12 asks.

Other:

- `VAULT_HEARTBEAT` goes out on every tick with the state, a rising seq and the drop total. If vaultd stops taking it, one HIGH record says so (vaultd locks itself after 3 periods), and one more when it is taken again.
- A new libsecpolev session starts its drop counter at 0, so the core starts counting from 0 too.
- `SENTRY_IN_DEGRADED` (from the QNX side: a `/proc` snapshot that could not be read whole, a full pid table) is one HIGH `EV_RESPONSE` saying "monitoring degraded"; it fires no rule.
- `SENTRY_STATUS` reports `alerts_open` as the HIGH and CRITICAL alerts raised since sentryd started, and `lockdown = 1` once sentryd has asked for LOCKDOWN since it started; it cannot see when an owner login clears either.
- A forged canary event needs the `canaryd_t` type, which only canaryd runs under (tab 2b TS8: staying undetected also needs a sentryd compromise).
- Records are built in place; `rec_valid` still puts a `gb_msg_t` (about 4 KB) on the stack per record, so T4's stack must allow for it.

## QNX side (tab 4)

    sentryd -b <baseline file> -s <state dir> -f <F events/s> [-B <buffers>]

`-B` is for testing only (scenario S6). It starts libsecpolev with fewer buffers than `SENTRY_SECPOLEV_BUFFERS` (1 to 16; it can never raise the count), so a flood makes libsecpolev drop events and R12's gap handling can be shown. sentryd says so on stderr at start. sentryd refuses `-B` (exit 2) when the loaded policy has no `test_t` type, so on a release image it cannot be used to make events drop. 16 buffers did not drop in S2 round 3.

All three are required. F comes from the benchmark (tab 6); there is no built-in value. The state directory holds the boot counter (`boot`) and must be sentryd's own with no group or other access. A baseline or counter that does not read cleanly stops the start: vaultd then gets no heartbeat and locks itself.

| Thread | Priority | Job |
| --- | --- | --- |
| T1 reader | FIFO 40 | `secpolev_wait_event()`, each event mapped (`sentry_map_event`) and queued; the drop counter read after each |
| T2 process | FIFO 35 | procmgr create and death pulses; the pid arrives in the pulse (`SIGEV_MAKE_UPDATEABLE`); type and name read from `/proc` at create, kept in the pid table for the death |
| T3 timer | FIFO 30 | sleeps to `sentry_next_wake()`, ticks, resumes L2 stops that are due, a snapshot of `/proc` every 5 P; reports a snapshot it could not read whole, or a full pid table, as `SENTRY_IN_DEGRADED` (once each time it starts) |
| T4 rules | RR 20 | drains the queue into the core, then a drop reading |
| S1, S2 | inherited | resource manager: `/dev/sentry/status` and `/dev/sentry/report` on one channel (`sentry_ch_t`), `/dev/sentry/canary` on another (`canary_ch_t`), because a channel has one type |

- T1 and T2 only queue, so a slow auditd never stops the reader draining libsecpolev. The queue holds 4,096 inputs; an input it cannot hold is added to the drop total, so it is a drop gap (R12), never silent.
- The drop total sent to the core is this session's: libsecpolev's count and the queue's losses, each from where it stood when monitoring last started (`sentry_drops_t`). Neither count is ever reset, so no loss is dropped or counted twice across a restart; a `MONITOR_DOWN` that waits for room in the queue is not a loss.
- The pid table (1,024) remembers the last 256 deaths. A snapshot read before a death or a create pulse never overrides it, so a dead process is not put back.
- Every call into the core holds one mutex. The calls the core makes back (auditd, vaultd, kill) run under it. A call to auditd or vaultd waits at most 2 P (`TimerTimeout` before the devctl, through the shared `gbq_call`); one that times out is a call that did not reach the server, and its connection is dropped. A hung auditd or vaultd therefore costs one late period, never sentryd's lock for good.
- Events: an ability test is `SENTRY_IN_ABILITY`, an attach or link `SENTRY_IN_PATH`. The `glovebox_canary`/`tick` check allowed for `canaryd_t` on object type `sentryd_t` is the canary; denied, from another type or on another object type it is `SENTRY_IN_REFUSED`, for R01. Other custom-permission checks are run by servers for a client, and the server reports its own refusals, so they are not taken twice. A type name too long to hold is unknown, never cut. An event's time is now minus its age in clock cycles.
- Devctls: the caller's type comes from its connection (`ConnectClientInfoExt`), its role from `gbrm_role_from_type`, then `gbrm_validate`. A canary tick then passes `secpol_check_permission(glovebox_canary tick)` against sentryd's own type, which is also what makes the canary event. libsecpol is not called from two threads at once: that check and the type-name lookups share one lock, which is taken last. Errors go back as tab 3's errno with no reply body. Steps 1 and 2 are only counted.
- L3 is SIGKILL; L2 is SIGSTOP and SIGCONT 5 s later. Both check first that the pid still has the type the rule named (a pid can be reused), and never touch pid 1 or sentryd. A stop is listed before it is made, so its resume is never lost; a stop that fails is taken off the list; a full list of 64 refuses the stop. L2 needs `signal:23,25` (SIGSTOP, SIGCONT) over the app UIDs in `sentryd_t`'s policy, alongside `signal:9` for L3.
- The stop list is in memory, so a sentryd crash or SLM restart would otherwise leave an L2-paused app paused with no one to resume it. At startup, before monitoring begins, sentryd SIGCONTs every app-type process; SIGCONT is a no-op for one that is not stopped, so this only clears an orphaned L2.
- Calls to auditd and vaultd keep their connection and reopen it after a broken one. A call that never reached the server keeps a record queued; only auditd's own refusal drops it.
- SIGTERM first resumes every process L2 stopped (if it still has the type it was stopped as), then ends monitoring (`SECPOLEV_SHUTDOWN_NOWAIT`: only the waiting thread may use IMMEDIATE) and exits; vaultd sees the heartbeat stop and locks. A flush runs only while libsecpolev is up, under the same lock as its shutdown.
- The boot counter's directory is opened once, never through a link, checked on that handle, and every file in it is reached through the handle.
- Policy (tab 5): `trace`, `public_channel`, `xprocess_query` (other processes' `/proc` files), `signal:9,23,25` (L3, and L2's SIGSTOP and SIGCONT) and `channel_connect:devb_t` (its state folder on `/data`, which the disk driver serves) for `sentryd_t`; `allow_attach` of the three paths with their channel types and of `/dev/name/local/_tracelog`; `allow canaryd_t sentryd_t:glovebox_canary tick`. The image needs `libsecpolev.so.1`.
- QNX 8.0 behaviours this code relies on but has not independently re-verified (documented for 7.1): that `debug_process_t` has `type_id`, the position of the type id after the groups in `ConnectClientInfoExt`, that `secpolev_init` runs again after `SECPOLEV_EVENT_END`, that a process read at its create pulse already has its own type (not its parent's), that create and death notification need no extra ability, and that the two paths of one channel and the canary path get the policy's channel types. The demo and tests behave as if all hold.

## Not built

R08 (a crash, as reported by a Glovebox dump handler) was dropped together with that handler: QNX's own dumper is kept away from driver data by the policy instead (S4).

R15 (login brute force) is in tab 6 but not in the tab 0 baseline, so it is not built; keyd's own back-off covers it.

The record cap is per process and spares HIGH and above (`JUDGE.md`, "Limits"). There is no cap per type, and a child's events are not counted against the process that started it, so a process that is refused over and over (R10 records), or one that keeps starting short-lived children, can still add many records.

An L2 stop is undone when its time is up, or, if sentryd ended first, by the SIGCONT to every app-type process when sentryd starts again. If sentryd stops for good (SLM's restart limit), an app it had stopped stays stopped.
