/*
 * s2common.h - helpers shared by the spike S2 programs (tab 0, spike S2).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef S2COMMON_H
#define S2COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Longest string printed from an event; longer ones end in "...". */
#define S2_STR_MAX 200u

/* Prints " errno=NAME(n)" for an error number. */
void s2_put_errno(FILE *f, int e);

/* Microseconds on CLOCK_MONOTONIC (0 if the clock fails). */
uint64_t s2_now_us(void);

/* Converts a ClockCycles() difference to microseconds without overflow.
 * Returns UINT64_MAX when cycles_per_sec is 0. */
uint64_t s2_cycles_to_us(uint64_t cycles, uint64_t cycles_per_sec);

/* Prints a string from another process in double quotes: quote, backslash
 * and every byte outside printable ASCII escaped, at most S2_STR_MAX bytes.
 * NULL prints as a bare "-". */
void s2_put_str(FILE *f, const char *s);

/* Parses a whole decimal number in [0, max]. Returns 0 on success. */
int s2_parse_uint(const char *s, unsigned long max, unsigned long *out);

/* Sorts v[0..n) and returns its median: the middle value, or for even n the
 * mean of the two middle values, rounded down. Returns 0 for n == 0. */
uint64_t s2_median(uint64_t *v, size_t n);

/* Sleeps for ms milliseconds, resuming after signals. */
void s2_sleep_ms(unsigned long ms);

#endif
