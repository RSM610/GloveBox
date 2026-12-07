#!/bin/sh
# coverage.sh - line coverage of every lib/, svc/, host/ and apps/ .c file (not the QNX-only
# main.c and *_qnx.c) from a --coverage build,
# using only gcov. Fails if any of those sources has no coverage data.
#
#   sh tests/coverage.sh <build dir> <minimum percent>
#
# SPDX-License-Identifier: Apache-2.0
set -eu

cd "$(dirname "$0")/.."
build=${1:-build/cov}
min=${2:-80}
report=build/coverage.txt
mkdir -p build
: > "$report"
fail=0

for src in $(find lib svc host apps -name "*.c" ! -name "*_main.c" ! -name "main.c" ! -name "*_qnx.c" | sort); do
    objdir="$build/$(dirname "$src")"
    line=$(gcov -n -o "$objdir" "$src" 2>/dev/null |
        awk -v f="$src" '
            /^File / { cur = $2; gsub(/\047/, "", cur) }
            /^Lines executed:/ && cur == f {
                split($2, a, ":"); pct = a[2]; sub(/%/, "", pct)
                print f, pct, $4; exit }')
    if [ -z "$line" ]; then
        echo "coverage: no data for $src (not built, or not in host.mk LIB_SRC?)"
        fail=1
        continue
    fi
    echo "$line" >> "$report"
done

awk -v min="$min" '
    { done += $2 * $3 / 100; total += $3; printf "%-36s %6.2f%% of %d lines\n", $1, $2, $3 }
    END {
        if (total == 0) { print "coverage: no data"; exit 1 }
        pct = 100 * done / total
        printf "TOTAL %.2f%% (gate %d%%)\n", pct, min
        exit pct + 0.0001 < min }' "$report" || fail=1

exit "$fail"
