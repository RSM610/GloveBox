/*
 * keyd_export.h - the debug export for scenario S2 (tab 7): TEST BUILDS ONLY.
 *
 * A keyd built with -DGB_DEBUG_EXPORT (keyd.mk DEBUG_EXPORT=1) and started
 * with -X <file> writes, after its start and after every command, the
 * device secret and every phone and recovery wrapper in the keystore to
 * <file> as a gbcarve list (one "hex:" line each). S2 then shows gbcarve
 * finds those bytes in a copy of the keystore partition taken before the
 * handover, and none in one taken after the boot-time erase.
 *
 * The file only grows: a pattern once written stays, so the secret and
 * wrappers a handover wipes from the keystore are still in the list
 * afterwards. Up to KEYD_EXPORT_MAX patterns are kept (gbcarve's limit);
 * past that, new ones are dropped and counted in the file's last comment.
 *
 * The release keyd never contains this: keyd_export.c is not linked and
 * -X is not parsed unless GB_DEBUG_EXPORT is set. Check a release binary
 * with `strings keyd | grep -c KEYD-DEBUG-EXPORT` (must be 0).
 *
 * The host build always has it, for UT-SR33-03.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef KEYD_EXPORT_H
#define KEYD_EXPORT_H

#include "keystore.h"

#define KEYD_EXPORT_MAX    256u /* = GBC_MAX_PATTERNS in host/gbcarve */
#define KEYD_EXPORT_BANNER "# KEYD-DEBUG-EXPORT: test build only, never in a release image"

/* Add the keystore's device secret and wrappers to the list at path
 * (created mode 0600 if missing). Slots that do not load are skipped, and
 * so is an all-zero value (a wiped header's secret is blank, not secret).
 * GB_EBUSY on an I/O error, GB_EINVAL on a bad argument or a list file
 * that is not one this wrote. */
gb_status_t keyd_export(const ks_backend_t *ks, const char *path);

#endif /* KEYD_EXPORT_H */
