/*
 * phonesync - benign demo app (M11, C9a). Runs as phonesync_t, which tab 5
 * grants the contacts and devices classes. Stores, lists and reads the
 * active driver's contacts and paired devices through vaultd, with the
 * marker strings the scenario chose (S1, S2).
 *
 *   phonesync put contacts|devices MARKER COUNT
 *   phonesync list contacts|devices
 *   phonesync get contacts|devices NAME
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
    static const uint32_t classes[] = {GB_CLASS_CONTACTS, GB_CLASS_DEVICES};
    const gbapp_link_t link = gbapp_qnx_link();
    return gbapp_vault_cli("phonesync", classes, 2, argc - 1, argv + 1, &link, stdout, stderr);
}
