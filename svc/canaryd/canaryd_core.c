/*
 * canaryd_core.c - canaryd tick schedule (M7).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "canaryd.h"

#include <string.h>

gb_status_t canary_init(canary_t *c, uint64_t period_ns, bool deny_test, uint64_t now_ns)
{
    if (c == NULL)
        return GB_EINVAL;
    memset(c, 0, sizeof *c);
    if (period_ns < GB_PERIOD_MIN_NS || period_ns > GB_PERIOD_MAX_NS ||
        now_ns > UINT64_MAX - 2u * period_ns)
        return GB_EINVAL;
    c->period_ns = period_ns;
    c->deny_test = deny_test;
    c->next_ns = now_ns; /* the first tick at once */
    c->ready = true;
    return GB_OK;
}

uint64_t canary_deadline(const canary_t *c)
{
    return c != NULL && c->ready ? c->next_ns : UINT64_MAX;
}

static enum canary_step stop(canary_t *c)
{
    c->ready = false;
    return CANARY_STOP;
}

enum canary_step canary_due(canary_t *c, uint64_t now_ns, canary_act_t *act)
{
    if (c == NULL || act == NULL || !c->ready)
        return CANARY_STOP;
    if (now_ns < c->next_ns)
        return CANARY_WAIT;
    const uint64_t p = c->period_ns;
    /* slots that passed while we slept; the next one after now */
    const uint64_t behind = (now_ns - c->next_ns) / p;
    if (behind > CANARY_MAX_BEHIND || now_ns > UINT64_MAX - 3u * p)
        return stop(c); /* the clock jumped, or is at its end */
    /* next <= now + 2 P, below UINT64_MAX - P after the check above */
    uint64_t next = c->next_ns + (behind + 1u) * p;
    uint64_t skip = behind;
    if (next - now_ns < p / 2u) { /* too close to this tick: wait one more slot */
        next += p;
        skip++;
    }
    c->next_ns = next;
    c->skipped += skip;
    c->last_seq = now_ns; /* above the last: now >= old deadline > old wake */
    c->ticks++;
    memset(act, 0, sizeof *act);
    act->tick.h.version = GB_PROTO_VERSION;
    act->tick.h.type = GB_MT_TICK;
    act->tick.seq = now_ns;
    act->deny_test = c->deny_test;
    return CANARY_TICK;
}

void canary_sent(canary_t *c, gb_status_t st)
{
    if (c != NULL && st != GB_OK)
        c->send_failed++;
}
