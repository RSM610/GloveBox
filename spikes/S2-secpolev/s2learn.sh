#!/bin/sh
# s2learn.sh - stage 1 of spike S2. Runs each spike type the same way stage 2
# will (reader in the background writing to a file, probes writing to the
# terminal), doing only what s2.policy means it to be allowed to do, so that
# secpolgenerate on the open-mode image records what the types need.
#
# Run as root on the target, from /data/s2 with s2reader, s2probe and the
# files "secret" and "public" in it (README, stage 1). It never runs a
# denied action: those must stay out of the generated policy.
#
# SPDX-License-Identifier: Apache-2.0
set -u
cd "$(dirname "$0")" || exit 1

echo "== reader, in the background, writing learn-reader.txt"
on -T s2reader_t ./s2reader -q > learn-reader.txt 2>&1 &
sleep 2

echo "== server"
on -T s2server_t ./s2probe serve &
sleep 2

echo "== allowed client"
on -T s2client_t ./s2probe tick 3 100

echo "== the other types start, open a readable file, and exit"
on -T s2noperm_t ./s2probe noop
on -T s2other_t ./s2probe noop
on -T s2other_t ./s2probe open /data/s2/public
on -u 100:100 -T s2other_t ./s2probe noop
on -u 100:100 -T s2other_t ./s2probe open /data/s2/public
on -T s2other_t ./s2probe load 2 1
on -T s2drop_t ./s2probe noop
on -T s2drop_t ./s2probe open /data/s2/public

echo "== stopping the reader and the server"
slay -f s2reader
slay -f s2probe
sleep 1
cat learn-reader.txt

echo "== tracelogger for 3 s, last: it may stop secpolgenerate from recording,"
echo "   and it may report that the trace system is busy"
on -T s2trace_t tracelogger -s 3 -f /data/s2/learn.kev &
sleep 5
kill $! 2>/dev/null
rm -f /data/s2/learn.kev

echo "== done; check the lines above against README, stage 1 step 3"
