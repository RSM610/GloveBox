/*
 * navapp - benign demo app (M11, C9a). Runs as navapp_t, which tab 5 grants
 * the nav class. Stores, lists and reads the active driver's nav history
 * through vaultd. Each record holds the marker string the scenario chose,
 * so the forensic test (S2) knows exactly what to search the disk for.
 *
 *   navapp put MARKER COUNT     store MARKER-0001 .. MARKER-COUNT
 *   navapp list                 the active driver's record names (S1 step 4)
 *   navapp get NAME             one record
 *
 * Exit status: 0 done, 1 refused by vaultd or the policy, 2 error.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>

#include "gbapp_qnx.h"

int main(int argc, char **argv)
{
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    static const uint32_t classes[] = {GB_CLASS_NAV};
    const gbapp_link_t link = gbapp_qnx_link();
    return gbapp_vault_cli("navapp", classes, 1, argc - 1, argv + 1, &link, stdout, stderr);
}
