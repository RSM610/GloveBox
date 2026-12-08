# canaryd (M7)

The monitor's heartbeat source. Every period P (`GB_PERIOD_NS`, 500 ms, pending spike S2) it sends `SENTRY_CANARY_TICK` to `/dev/sentry/canary`, a channel only `canaryd_t` may use. Interface: tab 3 v1. Design: tab 4.

| File | What |
| --- | --- |
| `canaryd.h`, `canaryd_core.c` | The tick schedule: deadlines, seq, what each tick asks for |

How the tick proves anything: sentryd checks a custom permission on each tick, and the libsecpolev event of that check is what tells sentryd the trace is alive. The devctl alone proves only that canaryd and the channel work. If spike S2 finds that such checks are not reported, canaryd is built with the deny test on: every period it also tests an ability its type is denied on purpose, and that denial is the event sentryd looks for. (Tab 4 has canaryd make the check itself; tab 3 v1 moved it into sentryd, and this follows tab 3.)

Rules the code keeps:

- P must be `GB_PERIOD_NS`, the same value sentryd and vaultd are given; P outside 10 ms to 10 s is refused.
- The first tick is due at once, so sentryd sees the canary as soon as canaryd starts (sentryd raises R13 if none comes within 2 P + 3P/5 of its own start).
- Deadlines sit on a fixed grid (start + n P). The QNX side sleeps to `canary_deadline()` with `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)`, so wake-up delays do not add up.
- `canary_due()` answers `CANARY_WAIT` (woken early: sleep again), `CANARY_TICK` (send it) or `CANARY_STOP` (exit; SLM restarts canaryd and sentryd sees the silence meanwhile).
- A late wake gives one tick, never a burst: grid slots that already passed are skipped and counted, and so is the next slot if it is less than P/2 away, so no two ticks are closer than P/2. sentryd sees the missing ticks.
- The seq is the wake time in nanoseconds. It rises strictly within one run, and across canaryd restarts in one boot because CLOCK_MONOTONIC does; sentryd refuses a seq that does not rise.
- A wake more than 7,200 periods (an hour) late means the clock or the system is broken: the canary stops rather than send a seq far ahead of the clock, which sentryd would hold against the next canaryd. The same happens when the clock nears its end.
- A failed send is only counted: sentryd notices the missing tick. `ticks`, `skipped` and `send_failed` go in the QNX side's stop message.

Tested alone and together with sentryd's core: over 2,000 periods with canaryd up to 10% late and 5 ms delivery, sentryd stays HEALTHY with no SUSPECT; a canaryd that starts 1.4 P after sentryd raises no R13; a restarted canaryd's first tick is accepted.

## QNX side (`canaryd_main.c`)

`canaryd`, built by `canaryd.mk`. One thread sleeps to `canary_deadline()`, asks `canary_due()`, sends `SENTRY_CANARY_TICK` over a kept connection to `/dev/sentry/canary`, and gives the result to `canary_sent()`. The deny test is off: spike S2 showed that sentryd's permission check on each tick is reported by libsecpolev. canaryd runs at the priority its launcher gives it and raises nothing. On `CANARY_STOP` it exits with status 1, and the supervisor restarts it.
