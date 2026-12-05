#!/bin/sh
# trace.sh - every test ID in tests/test-ids.txt is covered (tab 10).
#
#   sh tests/trace.sh build/test-results
#
# kind "unit": at least one Unity test function carries the ID, and every
#   function carrying it passed. A function carries an ID when a comment line
#   "/* <ID>:" or "/* <ID> " sits directly above its "static void test_" line;
#   an ID comment anywhere else fails the check.
# kind "fuzz": tests/fuzz/fuzz_<module>.c exists (the fuzz job runs it).
# Any other kind, a missing file, or a malformed line fails the check.
#
# SPDX-License-Identifier: Apache-2.0
set -eu

cd "$(dirname "$0")/.."
results=${1:-build/test-results}
ids=tests/test-ids.txt
fail=0

[ -r "$ids" ] || { echo "trace: cannot read $ids" >&2; exit 1; }
[ -d "$results" ] || { echo "trace: no results in $results" >&2; exit 1; }

# Exact-ID match: the ID followed by ':' or a space, never a longer ID.
functions_for() { # $1 = id, $2 = file
    awk -v id="$1" '
        {
            line = $0
            sub(/^[ \t]*/, "", line)
            if (index(line, "/* " id ":") == 1 || index(line, "/* " id " ") == 1) {
                want = 1; next
            }
        }
        want {
            if ($0 ~ /^static void test_[A-Za-z0-9_]*\(void\)/) {
                fn = $0; sub(/^static void /, "", fn); sub(/\(.*/, "", fn); print fn
            }
            want = 0
        }' "$2"
}

seen=$(mktemp)
trap 'rm -f "$seen"' EXIT

while read -r id kind module rest; do
    case "$id" in '' | '#'*) continue ;; esac
    if [ -z "$kind" ] || [ -z "$module" ] || [ -n "$rest" ]; then
        echo "BAD LINE: $id $kind $module $rest"
        fail=1
        continue
    fi
    if grep -qx "$id" "$seen"; then
        echo "DUPLICATE $id"
        fail=1
        continue
    fi
    echo "$id" >> "$seen"

    case "$kind" in
    unit)
        found=0
        for f in $(find tests/unit -name 'test_*.c' | sort); do
            for fn in $(functions_for "$id" "$f"); do
                found=1
                rel=${f#tests/unit/}
                out="$results/${rel%.c}.txt"
                if [ -f "$out" ] && grep -q "^[^:]*:[0-9]*:$fn:PASS\$" "$out"; then
                    echo "PASS $id $fn"
                else
                    echo "FAIL $id $fn (no PASS line in $out)"
                    fail=1
                fi
            done
        done
        if [ "$found" -eq 0 ]; then
            echo "MISSING $id: no test function carries this ID"
            fail=1
        fi
        ;;
    fuzz)
        if [ -f "tests/fuzz/fuzz_$module.c" ]; then
            echo "FUZZ $id tests/fuzz/fuzz_$module.c"
        else
            echo "MISSING $id: tests/fuzz/fuzz_$module.c does not exist"
            fail=1
        fi
        ;;
    *)
        echo "BAD KIND $id: '$kind' (use unit or fuzz)"
        fail=1
        ;;
    esac
done < "$ids"

# An ID comment must sit directly above a test function; otherwise that
# test is silently not traced.
for f in $(find tests/unit -name 'test_*.c' | sort); do
    dangling=$(awk '
        want && $0 !~ /^static void test_[A-Za-z0-9_]*\(void\)/ { print FILENAME ":" want }
        { want = 0 }
        /^[ \t]*\/\* UT-[A-Z0-9]+-[0-9]+[: ]/ { want = FNR }' "$f")
    for at in $dangling; do
        echo "DANGLING test ID comment at $at: not directly above a test function"
        fail=1
    done
done

exit "$fail"
