/*
 * flooder.h - attack app for scenario S6 (M11, C9c). Runs as
 * untrusted_app_t and makes denied ability tests at a set rate, to fill
 * libsecpolev's buffers until events are dropped (R11, R12):
 *
 *   flooder RATE SECONDS     RATE attempts per second (0 = as fast as
 *                            possible) for SECONDS seconds
 *
 * Attempt k is due k/RATE seconds after the start; when the process falls
 * behind it catches up without sleeping. Only EPERM counts as a refusal.
 * If an attempt is ever allowed, the policy is wrong and the flooder stops
 * (exit 1). Any other errno says nothing about the policy, so the flood
 * stops there too (exit 2). Exit 0 when at least one attempt was made and
 * every attempt was refused; 2 on a usage error.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef FLOODER_H
#define FLOODER_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define FLOODER_RATE_MAX    1000000ul
#define FLOODER_SECONDS_MAX 3600ul

typedef struct {
    uint64_t (*now_ns)(void *ctx);               /* monotonic */
    void (*sleep_until)(void *ctx, uint64_t ns); /* monotonic deadline */
    int (*attempt)(void *ctx);                   /* errno when refused, 0 when it worked */
    void *ctx;
} flooder_ops_t;

typedef struct {
    uint64_t attempts;
    uint64_t refused;
    uint64_t elapsed_ns;
    int last_err;
    bool allowed; /* an attempt worked: the policy grants the ability */
    bool failed;  /* an attempt failed with an errno other than EPERM */
} flooder_stats_t;

/* Runs the flood. Returns 0 when every attempt was refused with EPERM (and
 * there was at least one), 1 when an attempt was allowed, 2 when one failed
 * for another reason or none was made. */
int flooder_run(const flooder_ops_t *ops, unsigned long rate, unsigned long seconds,
                flooder_stats_t *st);

/* args are the arguments after the program name. */
int flooder_cli(int argc, char *const *args, const flooder_ops_t *ops, FILE *out, FILE *err);

#endif /* FLOODER_H */
