#!/bin/sh
# learn-tests.sh - run the 12 target unit tests as test_t (testing doc,
# step 3). On the stage 1 (open-mode) image it lets secpolgenerate record
# what test_t needs; on a secure test image it is step 3 itself.
#
# Run as root on the target from the folder that holds the test binaries
# (test_codec ... test_apps). The Glovebox services must not be running:
# sentryd's baseline has no test_t, so it would report every test process.
# test_t is a test type: its rules live in glovebox-test-launch.secpol, which
# the release image leaves out.
#
# SPDX-License-Identifier: Apache-2.0
set -u
cd "$(dirname "$0")" || exit 1

if pidin ar 2>/dev/null | grep -qE '(^|[ /])(auditd|vaultd|keyd|canaryd|sentryd)( |$)'; then
    echo "learn-tests.sh: stop the Glovebox services first" >&2
    exit 1
fi

for t in test_codec test_acl test_crypto test_keyd test_vaultd test_store \
         test_auditd test_canaryd test_sentryd test_health test_glue test_apps; do
    [ -x ./$t ] || { echo "== $t not built"; continue; }
    echo "== $t"
    time on -T test_t ./$t
    echo "exit $?"
done 2>&1
