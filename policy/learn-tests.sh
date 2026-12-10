#!/bin/sh
# learn-tests.sh - run the 14 target unit tests as test_t (testing doc,
# step 3). On the stage 1 (open-mode) image it lets secpolgenerate record
# what test_t needs; on a secure test image it is step 3 itself.
#
# Run as root on the target from the folder that holds the test binaries
# (test_codec ... test_apps). The Glovebox services must not be running:
# sentryd's baseline has no test_t, so it would report every test process.
# On an SLM image (image/README.md) this script stops them through SLM and
# starts them again at the end. test_t is a test type: its rules live in
# glovebox-test-launch.secpol, which the release image leaves out. The tests
# run from /data, which pathtrust does not trust, so test_t needs
# untrusted_exec there (test images only).
#
# SPDX-License-Identifier: Apache-2.0
set -u
cd "$(dirname "$0")" || exit 1

SLM=0
if [ -e /dev/slm ]; then
    SLM=1
    for c in sentryd canaryd keyd vaultd auditd; do slmctl "stop gb-$c" >/dev/null 2>&1; done
    sleep 2
fi
if pidin ar 2>/dev/null | grep -qE '(^|[ /])(auditd|vaultd|keyd|canaryd|sentryd)( |$)'; then
    echo "learn-tests.sh: stop the Glovebox services first" >&2
    exit 1
fi

for t in test_codec test_acl test_crypto test_keyd test_vaultd test_store \
         test_auditd test_canaryd test_sentryd test_health test_glue test_apps \
         test_gbmaint test_export; do
    [ -x ./$t ] || { echo "== $t not built"; continue; }
    echo "== $t"
    time on -T test_t ./$t
    echo "exit $?"
done 2>&1

if [ $SLM = 1 ]; then
    for c in auditd vaultd keyd canaryd sentryd; do slmctl "start gb-$c" >/dev/null 2>&1; done
fi
