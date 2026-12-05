/*
 * main.c - gbcarve command line (H1). The work is in gbcarve.c.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>

#include "gbcarve.h"

int main(int argc, char *argv[])
{
    gbc_opts_t o;
    const int rc = gbc_parse(argc, argv, &o, stderr);
    return rc != 0 ? rc : gbc_run(&o, stdout, stderr);
}
